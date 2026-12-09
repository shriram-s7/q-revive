"""OLT (Optical Line Terminal) emulator + metrics aggregation."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from backend.controller.policies import PolicyConfig, Tier
from backend.controller.rs_store import RsStore, StoredOnuState
from backend.crypto import (
    AuthMode,
    FullKexFin,
    FullKexInit,
    FullKexMode,
    OltFullKexHandshake,
    OltResumeSession,
    ResumeError,
    ResumeResp,
    ReplayDetectedError,
    MacVerificationError,
    create_psk_credential,
    hkdf_sha256,
)
from backend.emu.channel import ControlChannel
from backend.emu.clock import SimClock
from backend.emu.cpu import CpuPool
from backend.emu.dataplane import DataPlaneEngine
from backend.emu.onu import OnuNode, _make_fast_wire_bytes
from backend.emu.params import BenchParams


@dataclass
class SimulationMetrics:
    mode: str
    kex_mode: str
    num_onus: int
    fast_mode: bool
    sampled_real_crypto_onus: int
    sim_time_s: float
    pct_encrypted: float
    encrypted_count: int
    t50_s: Optional[float]
    t95_s: Optional[float]
    t100_s: Optional[float]
    tier1_t100_s: Optional[float]
    tier2_t100_s: Optional[float]
    messages_sent: int
    frames_sent: int
    bytes_sent: int
    dropped_loss: int
    dropped_congestion: int
    total_retries: int
    olt_cpu_avg_pct: float
    packets_verified_ok: int
    packets_held_no_key: int
    packets_decrypt_failed: int
    security_events_count: int
    deferred_refreshes_completed: int


class OltNode:
    """Emulates one OLT managing N ONUs over 1:64 PON ports."""

    def __init__(
        self,
        *,
        sim_mode: str,  # "naive" or "qrevive"
        kex_mode: FullKexMode,
        auth_mode: AuthMode = AuthMode.PSK,
        num_onus: int,
        seed: int,
        policy: PolicyConfig,
        bench: BenchParams,
        rs_store: Optional[RsStore] = None,
    ) -> None:
        self.sim_mode = sim_mode
        self.kex_mode = kex_mode
        self.auth_mode = auth_mode
        self.num_onus = num_onus
        self.seed = seed
        self.policy = policy
        self.bench = bench
        self.rs_store = rs_store

        self.num_ports = max(1, math.ceil(num_onus / policy.onus_per_port))
        self.clock = SimClock(0.0)
        self.rng = random.Random(seed)
        self.cpu_pool = CpuPool(
            self.clock,
            num_cores=policy.olt_cpu_cores,
            cpu_factor=policy.olt_cpu_factor,
        )
        self.channel = ControlChannel(
            clock=self.clock,
            policy=policy,
            rng=self.rng,
            num_ports=self.num_ports,
            mode=sim_mode,
        )
        self.dataplane = DataPlaneEngine()

        self.fast_mode = num_onus > policy.fast_mode_threshold
        real_indices = self._pick_real_crypto_indices(num_onus, policy)
        self.sampled_real_crypto_count = len(real_indices)

        # Per-ONU state
        self.onus: dict[str, OnuNode] = {}
        self.onu_list: list[OnuNode] = []
        self._olt_fullkex: dict[str, list[tuple[OltFullKexHandshake, int]]] = {}
        self._olt_resume: dict[str, OltResumeSession] = {}
        self._fast_olt_rs: dict[str, tuple[bytes, int, float]] = {}

        # Metrics & timeline tracking
        self.t_outage_end: float = 0.0
        self.encrypted_times: dict[str, float] = {}
        self.tier1_times: dict[str, float] = {}
        self.tier2_times: dict[str, float] = {}
        self.tier1_total: int = 0
        self.tier2_total: int = 0
        self.security_events: list[dict[str, Any]] = []
        self.deferred_refreshes_completed: int = 0

        # Optional hooks (for Packet Inspector, Attacker Tap, Replay Recorder)
        self.on_debug_x25519_olt: Optional[Callable[[str, bytes, FullKexMode], None]] = None
        self.on_debug_x25519_onu: Optional[Callable[[str, bytes, FullKexMode], None]] = None
        self.captured_resume_resps: list[tuple[str, bytes]] = []

        self._build_fleet(real_indices)

    def _pick_real_crypto_indices(self, num_onus: int, policy: PolicyConfig) -> set[int]:
        if num_onus <= policy.fast_mode_threshold:
            return set(range(num_onus))
        k = min(num_onus, policy.fast_mode_sample_size)
        sample_rng = random.Random(self.seed + 999)
        return set(sample_rng.sample(range(num_onus), k))

    def _build_fleet(self, real_indices: set[int]) -> None:
        # Deterministic city coordinates & tiers shared identically between Naive & Q-Revive
        topo_rng = random.Random(self.seed + 17)
        t1_cut = self.policy.tier1_pct
        t2_cut = t1_cut + self.policy.tier2_pct

        # Precompute splitter centres around OLT (0.5, 0.5)
        port_angles = [(2.0 * math.pi * p) / self.num_ports for p in range(self.num_ports)]
        port_centres = [
            (0.5 + 0.24 * math.cos(a), 0.5 + 0.24 * math.sin(a)) for a in port_angles
        ]

        for idx in range(self.num_onus):
            onu_id = f"onu-{idx:05d}"
            port_id = idx // self.policy.onus_per_port
            r_tier = topo_rng.random()
            if r_tier < t1_cut:
                tier = Tier.TIER1
                self.tier1_total += 1
            elif r_tier < t2_cut:
                tier = Tier.TIER2
                self.tier2_total += 1
            else:
                tier = Tier.TIER3

            cx, cy = port_centres[port_id]
            ang = topo_rng.uniform(0.0, 2.0 * math.pi)
            rad = topo_rng.uniform(0.02, 0.19)
            x = min(0.97, max(0.03, cx + rad * math.cos(ang)))
            y = min(0.97, max(0.03, cy + rad * math.sin(ang)))

            onu = OnuNode(
                onu_id=onu_id,
                idx=idx,
                port_id=port_id,
                tier=tier,
                x=x,
                y=y,
                kex_mode=self.kex_mode,
                auth_mode=self.auth_mode,
                real_crypto=(idx in real_indices),
                policy=self.policy,
                bench=self.bench,
                clock=self.clock,
                cpu_pool=self.cpu_pool,
                channel=self.channel,
                dataplane=self.dataplane,
                rng=random.Random(self.seed + 10_000 + idx),
                sim_mode=self.sim_mode,
            )
            onu.on_olt_receive = self.receive_from_onu
            onu.on_onu_online_signal = self._on_onu_online
            onu.on_encrypted = self._on_onu_encrypted
            onu.on_security_event = self._emit_security_event
            onu.on_debug_x25519 = self._forward_onu_x25519
            self.onus[onu_id] = onu
            self.onu_list.append(onu)
            self._olt_resume[onu_id] = OltResumeSession(onu_id)

    def _forward_onu_x25519(self, onu_id: str, sk_bytes: bytes, mode: FullKexMode) -> None:
        if self.on_debug_x25519_onu is not None:
            self.on_debug_x25519_onu(onu_id, sk_bytes, mode)

    def _emit_security_event(
        self, event_type: str, onu_id: str, port_id: int, detail: str
    ) -> None:
        self.security_events.append(
            {
                "time": round(self.clock.now, 4),
                "mode": self.sim_mode,
                "event_type": event_type,
                "onu_id": onu_id,
                "port_id": port_id,
                "detail": detail,
            }
        )

    # ------------------------------------------------------------------
    # Pre-outage provisioning & OLT Reboot / RS Store
    # ------------------------------------------------------------------
    def provision_steady_state(
        self,
        *,
        onus: Optional[list[OnuNode]] = None,
        run_real_pre_kex: bool = False,
        rs_lifetime_s: Optional[float] = None,
    ) -> None:
        """Establish pre-outage RS + session keys (simulating normal operation before blackout)."""
        targets = onus if onus is not None else self.onu_list
        lifetime = rs_lifetime_s if rs_lifetime_s is not None else self.policy.rs_lifetime_s
        batch: list[StoredOnuState] = []

        for onu in targets:
            if run_real_pre_kex and onu.real_crypto:
                from backend.crypto import OnuFullKexHandshake

                onu_hs = OnuFullKexHandshake(
                    onu.onu_id,
                    mode=self.kex_mode,
                    auth_mode=self.auth_mode,
                    psk=onu.psk,
                    rs_lifetime=lifetime,
                    capture_debug_x25519=True,
                )
                olt_hs = OltFullKexHandshake(
                    psk=onu.psk,
                    rs_lifetime=lifetime,
                    capture_debug_x25519=True,
                )
                init_m = onu_hs.create_init()
                resp_m = olt_hs.process_init(init_m, now=0.0)
                fin_m, u_keys = onu_hs.process_resp(resp_m, now=0.0)
                o_keys = olt_hs.process_fin(fin_m)
                if self.channel.on_wire_tap is not None:
                    self.channel.on_wire_tap(0.0, onu.port_id, onu.onu_id, "up", "FULL_KEX_INIT", init_m.to_bytes())
                    self.channel.on_wire_tap(0.0, onu.port_id, onu.onu_id, "down", "FULL_KEX_RESP", resp_m.to_bytes())
                    self.channel.on_wire_tap(0.0, onu.port_id, onu.onu_id, "up", "FULL_KEX_FIN", fin_m.to_bytes())
                if u_keys.debug_x25519_sk_bytes and self.on_debug_x25519_onu:
                    self.on_debug_x25519_onu(onu.onu_id, u_keys.debug_x25519_sk_bytes, self.kex_mode)
                if o_keys.debug_x25519_sk_bytes and self.on_debug_x25519_olt:
                    self.on_debug_x25519_olt(onu.onu_id, o_keys.debug_x25519_sk_bytes, self.kex_mode)
                rs = o_keys.resumption_secret
                s_key = o_keys.session_key
                expiry = o_keys.rs_expiry
            else:
                rs = hkdf_sha256(
                    onu.psk,
                    salt=b"pre-outage",
                    info=f"{self.seed}:{onu.onu_id}:{self.kex_mode.value}".encode(),
                    length=32,
                )
                s_key = rs[:16]
                expiry = lifetime

            method = (
                "full_kex_hybrid"
                if self.kex_mode == FullKexMode.HYBRID
                else "full_kex_classical"
            )
            onu.provision_pre_outage_rs(
                resumption_secret=rs, epoch=0, rs_expiry=expiry, last_method=method
            )
            onu.state = "encrypted"
            self.dataplane.activate_immediately(
                onu_id=onu.onu_id, session_key=s_key, epoch=0, method=method
            )

            if onu.real_crypto:
                self._olt_resume[onu.onu_id].install_full_kex(
                    resumption_secret=rs, rs_expiry=expiry, epoch=0
                )
            else:
                self._fast_olt_rs[onu.onu_id] = (rs, 0, expiry)

            if self.rs_store is not None:
                batch.append(
                    StoredOnuState(
                        onu_id=onu.onu_id,
                        port_id=onu.port_id,
                        tier=int(onu.tier),
                        resumption_secret=rs,
                        epoch=0,
                        rs_expiry=expiry,
                        kex_mode=self.kex_mode.value,
                        auth_mode=self.auth_mode.value,
                        last_method=method,
                        updated_at=0.0,
                    )
                )

        if self.rs_store is not None and batch:
            self.rs_store.batch_save(batch)

    def reboot_and_restore_from_db(self) -> int:
        """Simulate OLT reboot: clear volatile OLT RAM and restore RS state from SQLite."""
        self._olt_fullkex.clear()
        self._olt_resume = {onu.onu_id: OltResumeSession(onu.onu_id) for onu in self.onu_list}
        self._fast_olt_rs.clear()
        if self.rs_store is None:
            return 0
        restored = 0
        rows = self.rs_store.load_all()
        for onu_id, st in rows.items():
            onu = self.onus.get(onu_id)
            if onu is None or st.resumption_secret is None:
                continue
            if onu.real_crypto:
                self._olt_resume[onu_id].install_full_kex(
                    resumption_secret=st.resumption_secret,
                    rs_expiry=st.rs_expiry,
                    epoch=st.epoch,
                )
            else:
                self._fast_olt_rs[onu_id] = (
                    st.resumption_secret,
                    st.epoch,
                    st.rs_expiry,
                )
            restored += 1
        return restored

    # ------------------------------------------------------------------
    # Recovery & Protocol Handlers
    # ------------------------------------------------------------------
    def _on_onu_online(self, onu: OnuNode) -> None:
        """Called when an ONU powers up in Q-Revive mode with an existing RS."""
        tier_queue = int(onu.tier)
        if onu.real_crypto:
            olt_res = self._olt_resume[onu.onu_id]
            if olt_res.resumption_secret is None or self.clock.now >= olt_res.rs_expiry:
                event_type = (
                    "rs_missing_fallback"
                    if olt_res.resumption_secret is None
                    else "rs_expired_fallback"
                )
                self._emit_security_event(
                    event_type,
                    onu.onu_id,
                    onu.port_id,
                    "OLT missing/expired RS; falling back to low-priority FULL_KEX",
                )
                onu._start_full_kex(tier_queue=4, is_refresh=False)
                return
            req = olt_res.create_req(now=self.clock.now)
            req_bytes = req.to_bytes()
        else:
            fast_entry = self._fast_olt_rs.get(onu.onu_id)
            if fast_entry is None or self.clock.now >= fast_entry[2]:
                onu._start_full_kex(tier_queue=4, is_refresh=False)
                return
            req_len = self.bench.msg_sizes["resume"]["req_bytes"]
            req_bytes = _make_fast_wire_bytes(0x11, onu.onu_id, req_len)

        cpu_cost = 2.0 * self.bench.hkdf_s + self.bench.hmac_s

        def _after_cpu() -> None:
            if onu.state == "offline":
                return
            self.channel.send(
                onu_id=onu.onu_id,
                port_id=onu.port_id,
                direction="down",
                msg_type="RESUME_REQ",
                raw_bytes=req_bytes,
                tier_queue=tier_queue,
                deliver_cb=onu.receive_resume_req,
            )

        self.cpu_pool.submit(cpu_cost, _after_cpu)

    def _olt_fullkex_init_cpu_s(self) -> float:
        base = (
            self.bench.x25519_keygen_exchange_s
            + 4.0 * self.bench.hkdf_s
            + self.bench.hmac_s
        )
        if self.kex_mode == FullKexMode.HYBRID:
            base += self.bench.mlkem_encaps_s
        return base

    def receive_from_onu(self, onu_id: str, msg_type: str, raw: bytes) -> None:
        onu = self.onus[onu_id]
        tier_queue = (
            0
            if self.sim_mode == "naive"
            else (onu._active_tier_queue if msg_type.startswith("FULL_KEX") else int(onu.tier))
        )

        if msg_type == "FULL_KEX_INIT":
            cpu_cost = self._olt_fullkex_init_cpu_s()

            def _handle_init() -> None:
                if onu.state == "offline":
                    return
                if onu.real_crypto:
                    init_msg = FullKexInit.from_bytes(raw)
                    olt_hs = OltFullKexHandshake(
                        psk=onu.psk,
                        rs_lifetime=self.policy.rs_lifetime_s,
                        capture_debug_x25519=True,
                    )
                    resp_msg = olt_hs.process_init(init_msg, now=self.clock.now)
                    pend_list = self._olt_fullkex.setdefault(onu_id, [])
                    pend_list.append((olt_hs, tier_queue))
                    if len(pend_list) > 4:
                        pend_list.pop(0)
                    resp_bytes = resp_msg.to_bytes()
                else:
                    key_name = (
                        "full_kex_hybrid_psk"
                        if self.kex_mode == FullKexMode.HYBRID
                        else "full_kex_classical_psk"
                    )
                    resp_bytes = _make_fast_wire_bytes(
                        0x02, onu_id, self.bench.msg_sizes[key_name]["resp_bytes"]
                    )
                self.channel.send(
                    onu_id=onu_id,
                    port_id=onu.port_id,
                    direction="down",
                    msg_type="FULL_KEX_RESP",
                    raw_bytes=resp_bytes,
                    tier_queue=tier_queue,
                    deliver_cb=lambda b, u=onu, tq=tier_queue: u.receive_full_kex_resp(
                        b, tier_queue=tq
                    ),
                )

            self.cpu_pool.submit(cpu_cost, _handle_init)

        elif msg_type == "FULL_KEX_FIN":
            cpu_cost = self.bench.hmac_s

            def _handle_fin() -> None:
                if onu.real_crypto:
                    pend_list = self._olt_fullkex.get(onu_id)
                    if not pend_list:
                        return
                    fin_obj = FullKexFin.from_bytes(raw)
                    keys = None
                    matched_idx = -1
                    for idx_h in range(len(pend_list) - 1, -1, -1):
                        olt_hs, _ = pend_list[idx_h]
                        try:
                            keys = olt_hs.process_fin(fin_obj)
                            matched_idx = idx_h
                            break
                        except Exception:
                            continue
                    if keys is None:
                        self._emit_security_event(
                            "mac_failure", onu_id, onu.port_id, "FULL_KEX_FIN mac_U invalid"
                        )
                        return
                    pend_list.pop(matched_idx)
                    if not pend_list:
                        self._olt_fullkex.pop(onu_id, None)
                    if keys.debug_x25519_sk_bytes and self.on_debug_x25519_olt:
                        self.on_debug_x25519_olt(onu_id, keys.debug_x25519_sk_bytes, self.kex_mode)
                    self._olt_resume[onu_id].install_full_kex(
                        resumption_secret=keys.resumption_secret,
                        rs_expiry=keys.rs_expiry,
                        epoch=keys.epoch,
                    )
                    if self.rs_store is not None:
                        self.rs_store.save_onu_state(
                            StoredOnuState(
                                onu_id=onu_id,
                                port_id=onu.port_id,
                                tier=int(onu.tier),
                                resumption_secret=keys.resumption_secret,
                                epoch=keys.epoch,
                                rs_expiry=keys.rs_expiry,
                                kex_mode=self.kex_mode.value,
                                auth_mode=self.auth_mode.value,
                                last_method=onu.last_method,
                                updated_at=self.clock.now,
                            )
                        )
                else:
                    new_rs = onu._fast_rs or b"\x00" * 32
                    self._fast_olt_rs[onu_id] = (
                        new_rs,
                        0,
                        self.clock.now + self.policy.rs_lifetime_s,
                    )
                if onu.last_method == "deferred_refresh":
                    self.deferred_refreshes_completed += 1
                self.dataplane.send_sample_frame(
                    onu_id=onu_id,
                    port_id=onu.port_id,
                    sim_time=self.clock.now,
                    real_crypto=onu.real_crypto,
                )

            self.cpu_pool.submit(cpu_cost, _handle_fin)

        elif msg_type == "RESUME_RESP":
            if len(self.captured_resume_resps) < 256 and onu.real_crypto:
                self.captured_resume_resps.append((onu_id, raw))
            cpu_cost = 2.0 * self.bench.hkdf_s + 2.0 * self.bench.hmac_s

            def _handle_resume_resp() -> None:
                if onu.real_crypto:
                    olt_res = self._olt_resume[onu_id]
                    try:
                        resp = ResumeResp.from_bytes(raw)
                        ack, keys = olt_res.handle_resp(resp, now=self.clock.now)
                    except ReplayDetectedError as exc:
                        self._emit_security_event(
                            "replay_rejected", onu_id, onu.port_id, str(exc)
                        )
                        return
                    except MacVerificationError as exc:
                        self._emit_security_event(
                            "mac_failure", onu_id, onu.port_id, str(exc)
                        )
                        onu._start_full_kex(tier_queue=4, is_refresh=False)
                        return
                    except ResumeError as exc:
                        self._emit_security_event(
                            "resume_fallback", onu_id, onu.port_id, str(exc)
                        )
                        onu._start_full_kex(tier_queue=4, is_refresh=False)
                        return
                    ack_bytes = ack.to_bytes()
                    if self.rs_store is not None:
                        self.rs_store.save_onu_state(
                            StoredOnuState(
                                onu_id=onu_id,
                                port_id=onu.port_id,
                                tier=int(onu.tier),
                                resumption_secret=keys.next_resumption_secret,
                                epoch=keys.epoch,
                                rs_expiry=keys.rs_expiry,
                                kex_mode=self.kex_mode.value,
                                auth_mode=self.auth_mode.value,
                                last_method="resume",
                                updated_at=self.clock.now,
                            )
                        )
                else:
                    entry = self._fast_olt_rs.get(onu_id)
                    if entry is None:
                        onu._start_full_kex(tier_queue=4, is_refresh=False)
                        return
                    rs, ep, exp = entry
                    new_rs = hkdf_sha256(rs, salt=None, info=b"ratchet", length=32)
                    self._fast_olt_rs[onu_id] = (new_rs, ep + 1, exp)
                    ack_bytes = _make_fast_wire_bytes(
                        0x13, onu_id, self.bench.msg_sizes["resume"]["ack_bytes"]
                    )

                self.channel.send(
                    onu_id=onu_id,
                    port_id=onu.port_id,
                    direction="down",
                    msg_type="RESUME_ACK",
                    raw_bytes=ack_bytes,
                    tier_queue=int(onu.tier),
                    deliver_cb=onu.receive_resume_ack,
                )

            self.cpu_pool.submit(cpu_cost, _handle_resume_resp)

    def inject_replay_resume_resp(self, onu_id: str, raw: bytes) -> bool:
        """Attempt to replay a recorded RESUME_RESP; returns True if rejected."""
        before = len(self.security_events)
        if onu_id not in self.onus:
            return False
        olt_res = self._olt_resume[onu_id]
        try:
            resp = ResumeResp.from_bytes(raw)
            olt_res.handle_resp(resp, now=self.clock.now)
            return False
        except ResumeError as exc:
            self._emit_security_event(
                "replay_rejected", onu_id, self.onus[onu_id].port_id, f"Replayed RESUME_RESP blocked: {exc}"
            )
            return len(self.security_events) > before

    def _on_onu_encrypted(self, onu: OnuNode) -> None:
        t = self.clock.now
        self.encrypted_times[onu.onu_id] = t
        if onu.tier == Tier.TIER1:
            self.tier1_times[onu.onu_id] = t
        elif onu.tier == Tier.TIER2:
            self.tier2_times[onu.onu_id] = t

        # Verify end-to-end AES-128-CTR data plane immediately upon key activation
        self.dataplane.send_sample_frame(
            onu_id=onu.onu_id,
            port_id=onu.port_id,
            sim_time=t,
            real_crypto=onu.real_crypto,
        )

        # In Q-Revive mode, schedule deferred PQC refresh if recovered via RESUME
        if self.sim_mode == "qrevive" and onu.last_method == "resume":
            delay = self.rng.uniform(
                max(5.0, 0.05 * self.policy.refresh_window_s),
                max(10.0, self.policy.refresh_window_s),
            )
            self.clock.schedule(delay, onu.start_deferred_refresh)

    def all_encrypted(self) -> bool:
        return all(o.state == "encrypted" for o in self.onu_list)

    def snapshot_metrics(self) -> SimulationMetrics:
        enc_count = sum(1 for o in self.onu_list if o.state == "encrypted")
        pct = (enc_count / self.num_onus * 100.0) if self.num_onus else 100.0
        sorted_t = sorted(self.encrypted_times.values())

        def _quantile(q: float) -> Optional[float]:
            if enc_count < math.ceil(self.num_onus * q) or not sorted_t:
                return None
            idx = min(len(sorted_t) - 1, max(0, math.ceil(self.num_onus * q) - 1))
            return round(sorted_t[idx], 4)

        t1_done = len(self.tier1_times) >= self.tier1_total and self.tier1_total > 0
        t2_done = len(self.tier2_times) >= self.tier2_total and self.tier2_total > 0
        total_retries = sum(o.retries for o in self.onu_list)
        sim_elapsed = max(self.clock.now, 1e-6)
        avg_cpu = min(
            100.0,
            (self.cpu_pool.total_busy_s / (sim_elapsed * self.cpu_pool.num_cores)) * 100.0,
        )

        return SimulationMetrics(
            mode=self.sim_mode,
            kex_mode=self.kex_mode.value,
            num_onus=self.num_onus,
            fast_mode=self.fast_mode,
            sampled_real_crypto_onus=self.sampled_real_crypto_count,
            sim_time_s=round(self.clock.now, 4),
            pct_encrypted=round(pct, 2),
            encrypted_count=enc_count,
            t50_s=_quantile(0.50),
            t95_s=_quantile(0.95),
            t100_s=_quantile(1.00),
            tier1_t100_s=round(max(self.tier1_times.values()), 4) if t1_done else None,
            tier2_t100_s=round(max(self.tier2_times.values()), 4) if t2_done else None,
            messages_sent=self.channel.total_messages_sent,
            frames_sent=self.channel.total_frames_sent,
            bytes_sent=self.channel.total_bytes_sent,
            dropped_loss=self.channel.total_dropped_loss,
            dropped_congestion=self.channel.total_dropped_congestion,
            total_retries=total_retries,
            olt_cpu_avg_pct=round(avg_cpu, 2),
            packets_verified_ok=self.dataplane.packets_verified_ok,
            packets_held_no_key=self.dataplane.packets_held_no_key,
            packets_decrypt_failed=self.dataplane.packets_decrypt_failed,
            security_events_count=len(self.security_events),
            deferred_refreshes_completed=self.deferred_refreshes_completed,
        )
