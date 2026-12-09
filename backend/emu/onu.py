"""ONU (home fibre modem) state machine for Naive and Q-Revive recovery."""

from __future__ import annotations

import os
import random
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from backend.controller.policies import PolicyConfig, Tier
from backend.crypto import (
    AuthMode,
    FullKexError,
    FullKexFin,
    FullKexMode,
    FullKexResp,
    OltResumeSession,
    OnuFullKexHandshake,
    OnuResumeState,
    ResumeAck,
    ResumeError,
    ResumeReq,
    ResumeResp,
    RsExpiredError,
    RsMissingError,
    create_psk_credential,
    hkdf_sha256,
)
from backend.emu.channel import ControlChannel
from backend.emu.clock import SimClock, _Event
from backend.emu.cpu import CpuPool
from backend.emu.dataplane import DataPlaneEngine
from backend.emu.params import BenchParams


def _make_fast_wire_bytes(msg_tag: int, onu_id: str, total_len: int) -> bytes:
    """Create deterministic wire bytes of exact benchmarked serialized length."""
    header = struct.pack("!B", msg_tag) + onu_id.encode("utf-8")[:32]
    if len(header) >= total_len:
        return header[:total_len]
    return header + b"\x00" * (total_len - len(header))


@dataclass
class OnuNode:
    onu_id: str
    idx: int
    port_id: int
    tier: Tier
    x: float
    y: float
    kex_mode: FullKexMode
    auth_mode: AuthMode
    real_crypto: bool
    policy: PolicyConfig
    bench: BenchParams
    clock: SimClock
    cpu_pool: CpuPool
    channel: ControlChannel
    dataplane: DataPlaneEngine
    rng: random.Random
    sim_mode: str  # "naive" or "qrevive"

    psk: bytes = field(init=False)
    state: str = "offline"  # offline | waiting | congested | encrypted
    last_method: str = "none"  # none | full_kex_classical | full_kex_hybrid | resume | deferred_refresh
    epoch: int = 0
    rs_expiry: float = 0.0
    retries: int = 0
    power_up_at: Optional[float] = None
    encrypted_at: Optional[float] = None
    recovery_latency_s: Optional[float] = None

    # Crypto states
    resume_state: OnuResumeState = field(init=False)
    _fast_rs: Optional[bytes] = None
    _fast_session_key: Optional[bytes] = None
    _active_fullkex: Optional[OnuFullKexHandshake] = None
    _cached_init_bytes: Optional[bytes] = None
    _attempt_id: int = 0
    _in_flight: bool = False
    _is_refresh: bool = False
    _active_tier_queue: int = 3
    _timeout_ev: Optional[_Event] = None
    _backoff_s: float = 0.0
    _resume_backoff_s: float = 0.0

    # Callbacks wired by OltNode / Runner
    on_encrypted: Optional[Callable[[OnuNode], None]] = None
    on_olt_receive: Optional[Callable[[str, str, bytes], None]] = None
    on_onu_online_signal: Optional[Callable[[OnuNode], None]] = None
    on_security_event: Optional[Callable[[str, str, int, str], None]] = None
    on_debug_x25519: Optional[Callable[[str, bytes, FullKexMode], None]] = None

    # Optional ML-DSA keys
    onu_mldsa_sk: Optional[bytes] = None
    olt_mldsa_pk: Optional[bytes] = None

    def __post_init__(self) -> None:
        self.psk = create_psk_credential(self.onu_id)
        self.resume_state = OnuResumeState(self.onu_id)
        self.dataplane.register_onu(self.onu_id)

    def provision_pre_outage_rs(
        self,
        *,
        resumption_secret: bytes,
        epoch: int,
        rs_expiry: float,
        last_method: str = "full_kex_hybrid",
    ) -> None:
        """Install pre-outage RS (protected non-volatile storage on ONU)."""
        self.epoch = epoch
        self.rs_expiry = rs_expiry
        self.last_method = last_method
        if self.real_crypto:
            self.resume_state.install_full_kex(
                resumption_secret=resumption_secret,
                rs_expiry=rs_expiry,
                epoch=epoch,
            )
        else:
            self._fast_rs = resumption_secret

    def wipe_rs(self) -> None:
        """Simulate fresh/cold ONU with no RS (e.g. mass first-join)."""
        self.epoch = 0
        self.rs_expiry = 0.0
        self.resume_state.clear_rs()
        self._fast_rs = None

    def power_down(self) -> None:
        """Power outage: cancels active timers and wipes volatile session key (RS survives)."""
        self.state = "offline"
        self._in_flight = False
        self._active_fullkex = None
        self._cached_init_bytes = None
        if self._timeout_ev is not None:
            self._timeout_ev.cancelled = True
            self._timeout_ev = None
        self.dataplane.clear_session_keys(self.onu_id)
        self._fast_session_key = None

    def power_up(self, *, at_time: Optional[float] = None) -> None:
        """Schedule or immediately execute power restoration."""
        if at_time is not None and at_time > self.clock.now:
            self.clock.schedule_at(at_time, self._on_power_up)
        else:
            self._on_power_up()

    def _on_power_up(self) -> None:
        self.power_up_at = self.clock.now
        self.encrypted_at = None
        self.recovery_latency_s = None
        self.state = "waiting"
        self._in_flight = False
        self._is_refresh = False
        self._backoff_s = self.policy.qrevive_base_timeout_s
        self._resume_backoff_s = self.policy.qrevive_resume_timeout_s

        if self.sim_mode == "naive":
            # Naive mode: always immediately blast FULL_KEX_INIT regardless of RS
            self._start_full_kex(tier_queue=0, is_refresh=False)
        else:
            # Q-Revive: if ONU has valid RS, announce readiness so OLT schedules RESUME by tier
            has_rs = (
                self.resume_state.resumption_secret is not None
                if self.real_crypto
                else self._fast_rs is not None
            )
            if has_rs and self.clock.now < self.rs_expiry and self.on_onu_online_signal is not None:
                self._in_flight = True
                self._arm_resume_timeout()
                self.on_onu_online_signal(self)
            elif has_rs and self.clock.now >= self.rs_expiry:
                if self.on_security_event:
                    self.on_security_event(
                        "rs_expired_fallback",
                        self.onu_id,
                        self.port_id,
                        "ONU RS expired on power-up; queuing low-priority FULL_KEX",
                    )
                self._start_full_kex(tier_queue=4, is_refresh=False)
            else:
                # Cold first-join (no RS): honour ONU priority tier + jittered backoff
                self._start_full_kex(tier_queue=int(self.tier), is_refresh=False)

    def start_deferred_refresh(self) -> None:
        """Deferred PQC refresh (Section 4.4): lowest-priority FULL_KEX over leftover budget."""
        if self.state != "encrypted" or self._in_flight:
            return
        self._start_full_kex(tier_queue=5, is_refresh=True)

    # ------------------------------------------------------------------
    # FULL_KEX (real crypto or benchmarked Fast Mode)
    # ------------------------------------------------------------------
    def _full_kex_msg_sizes(self) -> dict[str, int]:
        if self.kex_mode == FullKexMode.HYBRID:
            key = (
                "full_kex_hybrid_mldsa65"
                if self.auth_mode == AuthMode.MLDSA65
                else "full_kex_hybrid_psk"
            )
        else:
            key = "full_kex_classical_psk"
        return self.bench.msg_sizes[key]

    def _onu_fullkex_init_cpu_s(self) -> float:
        if self.kex_mode == FullKexMode.HYBRID:
            return (
                self.bench.mlkem_keygen_s + self.bench.x25519_keygen_s
            ) * self.policy.onu_cpu_factor
        return self.bench.x25519_keygen_s * self.policy.onu_cpu_factor

    def _onu_fullkex_fin_cpu_s(self) -> float:
        base = (
            self.bench.x25519_exchange_s
            + 4.0 * self.bench.hkdf_s
            + 2.0 * self.bench.hmac_s
        )
        if self.kex_mode == FullKexMode.HYBRID:
            base += self.bench.mlkem_decaps_s
        return base * self.policy.onu_cpu_factor

    def _start_full_kex(self, *, tier_queue: int, is_refresh: bool) -> None:
        if self.state == "offline":
            return
        self._in_flight = True
        self._is_refresh = is_refresh
        self._active_tier_queue = tier_queue
        self._attempt_id += 1
        attempt = self._attempt_id

        # ONU CPU cost to generate ephemeral keys + FULL_KEX_INIT
        cpu_cost = self._onu_fullkex_init_cpu_s()

        def _after_cpu() -> None:
            if self.state == "offline" or attempt != self._attempt_id:
                return
            if self.real_crypto:
                hs = OnuFullKexHandshake(
                    self.onu_id,
                    mode=self.kex_mode,
                    auth_mode=self.auth_mode,
                    psk=self.psk,
                    onu_mldsa_sk=self.onu_mldsa_sk,
                    olt_mldsa_pk=self.olt_mldsa_pk,
                    rs_lifetime=self.policy.rs_lifetime_s,
                    capture_debug_x25519=True,
                )
                init_msg = hs.create_init()
                self._active_fullkex = hs
                init_bytes = init_msg.to_bytes()
            else:
                init_len = self._full_kex_msg_sizes()["init_bytes"]
                init_bytes = _make_fast_wire_bytes(0x01, self.onu_id, init_len)
            self._cached_init_bytes = init_bytes
            self._send_full_kex_init(attempt=attempt, tier_queue=tier_queue)

        self.clock.schedule(cpu_cost, _after_cpu)

    def _send_full_kex_init(self, *, attempt: int, tier_queue: int) -> None:
        if (
            self.state == "offline"
            or attempt != self._attempt_id
            or self._cached_init_bytes is None
        ):
            return
        init_bytes = self._cached_init_bytes
        self.channel.send(
            onu_id=self.onu_id,
            port_id=self.port_id,
            direction="up",
            msg_type="FULL_KEX_INIT",
            raw_bytes=init_bytes,
            tier_queue=tier_queue,
            deliver_cb=lambda raw: (
                self.on_olt_receive(self.onu_id, "FULL_KEX_INIT", raw)
                if self.on_olt_receive
                else None
            ),
        )
        self._arm_fullkex_timeout(attempt=attempt, tier_queue=tier_queue)

    def _arm_fullkex_timeout(self, *, attempt: int, tier_queue: int) -> None:
        if self._timeout_ev is not None:
            self._timeout_ev.cancelled = True
        if self.sim_mode == "naive":
            delay = self.policy.naive_timeout_s  # Fixed timeout, zero jitter
        else:
            jitter = 1.0 + self.rng.uniform(
                -self.policy.qrevive_jitter, self.policy.qrevive_jitter
            )
            delay = min(self.policy.qrevive_max_backoff_s, self._backoff_s * jitter)
            # Adaptive: never time out a message that is only waiting in the OLT queue
            delay = max(delay, 2.0 * self.channel.estimated_queue_delay_s(tier_queue) + self.policy.qrevive_base_timeout_s)

        def _on_timeout() -> None:
            if self.state == "offline" or not self._in_flight or attempt != self._attempt_id:
                return
            self.retries += 1
            if not self._is_refresh:
                self.state = "congested"
            if self.sim_mode == "qrevive":
                self._backoff_s = min(self.policy.qrevive_max_backoff_s, self._backoff_s * 1.8)
            # Re-transmit INIT (in Naive mode, immediate fixed-interval retry!)
            self._send_full_kex_init(attempt=attempt, tier_queue=tier_queue)

        self._timeout_ev = self.clock.schedule(delay, _on_timeout)

    def receive_full_kex_resp(self, raw: bytes, *, tier_queue: int) -> None:
        """Handle FULL_KEX_RESP from OLT."""
        if self.state == "offline" or not self._in_flight:
            return
        attempt = self._attempt_id
        cpu_cost = self._onu_fullkex_fin_cpu_s()

        def _after_cpu() -> None:
            if self.state == "offline" or not self._in_flight or attempt != self._attempt_id:
                return

            if self.real_crypto:
                if self._active_fullkex is None:
                    return
                try:
                    resp = FullKexResp.from_bytes(raw)
                    fin_msg, keys = self._active_fullkex.process_resp(resp, now=self.clock.now)
                except FullKexError:
                    # Stale FULL_KEX_RESP from an earlier power cycle / attempt; ignore and wait for current attempt
                    return
                if self._timeout_ev is not None:
                    self._timeout_ev.cancelled = True
                    self._timeout_ev = None
                fin_bytes = fin_msg.to_bytes()
                if keys.debug_x25519_sk_bytes is not None and self.on_debug_x25519 is not None:
                    self.on_debug_x25519(self.onu_id, keys.debug_x25519_sk_bytes, self.kex_mode)
                self._install_fullkex_keys(
                    session_key=keys.session_key,
                    rs=keys.resumption_secret,
                    epoch=keys.epoch,
                    rs_expiry=keys.rs_expiry,
                )
            else:
                if self._timeout_ev is not None:
                    self._timeout_ev.cancelled = True
                    self._timeout_ev = None
                fin_len = self._full_kex_msg_sizes()["fin_bytes"]
                fin_bytes = _make_fast_wire_bytes(0x03, self.onu_id, fin_len)
                sim_key = hkdf_sha256(
                    self.psk,
                    salt=b"fast",
                    info=f"{self.onu_id}:{self.clock.now:.6f}".encode(),
                    length=16,
                )
                sim_rs = hkdf_sha256(sim_key, salt=None, info=b"fast-rs", length=32)
                self._install_fullkex_keys(
                    session_key=sim_key,
                    rs=sim_rs,
                    epoch=0,
                    rs_expiry=self.clock.now + self.policy.rs_lifetime_s,
                )

            self.channel.send(
                onu_id=self.onu_id,
                port_id=self.port_id,
                direction="up",
                msg_type="FULL_KEX_FIN",
                raw_bytes=fin_bytes,
                tier_queue=tier_queue,
                deliver_cb=lambda b: (
                    self.on_olt_receive(self.onu_id, "FULL_KEX_FIN", b)
                    if self.on_olt_receive
                    else None
                ),
            )

        self.clock.schedule(cpu_cost, _after_cpu)

    def _install_fullkex_keys(
        self,
        *,
        session_key: bytes,
        rs: bytes,
        epoch: int,
        rs_expiry: float,
    ) -> None:
        self._in_flight = False
        self._active_fullkex = None
        self._cached_init_bytes = None
        self.epoch = epoch
        self.rs_expiry = rs_expiry

        if self.real_crypto:
            self.resume_state.install_full_kex(
                resumption_secret=rs, rs_expiry=rs_expiry, epoch=epoch
            )
        else:
            self._fast_rs = rs
            self._fast_session_key = session_key

        if self._is_refresh:
            self.last_method = "deferred_refresh"
        elif self.kex_mode == FullKexMode.HYBRID:
            self.last_method = "full_kex_hybrid"
        else:
            self.last_method = "full_kex_classical"

        if not self._is_refresh:
            self.state = "encrypted"
            self.encrypted_at = self.clock.now
            if self.power_up_at is not None:
                self.recovery_latency_s = self.encrypted_at - self.power_up_at
            self.dataplane.activate_immediately(
                onu_id=self.onu_id,
                session_key=session_key,
                epoch=epoch,
                method=self.last_method,
            )
            if self.on_encrypted is not None:
                self.on_encrypted(self)
        else:
            # Deferred refresh activates at future frame counter (Section 4.3)
            self.dataplane.schedule_key_activation(
                onu_id=self.onu_id,
                session_key=session_key,
                epoch=epoch,
                method="full_kex_hybrid" if self.kex_mode == FullKexMode.HYBRID else "full_kex_classical",
                lead_frames=self.policy.activation_frame_lead,
            )

    # ------------------------------------------------------------------
    # RESUME (Q-Revive)
    # ------------------------------------------------------------------
    def _onu_resume_cpu_s(self) -> float:
        return (
            2.0 * self.bench.hkdf_s + self.bench.hmac_s
        ) * self.policy.onu_cpu_factor

    def receive_resume_req(self, raw: bytes) -> None:
        """Handle RESUME_REQ from OLT."""
        if self.state == "offline" or self.state == "encrypted":
            return
        tier_queue = int(self.tier)
        cpu_cost = self._onu_resume_cpu_s()
        attempt = self._attempt_id

        def _after_cpu() -> None:
            if self.state == "offline" or self.state == "encrypted" or attempt != self._attempt_id:
                return
            if self.real_crypto:
                req = ResumeReq.from_bytes(raw)
                try:
                    resp = self.resume_state.handle_req(req, now=self.clock.now)
                except (RsMissingError, RsExpiredError) as exc:
                    if self.on_security_event:
                        self.on_security_event(
                            "rs_expired_fallback" if isinstance(exc, RsExpiredError) else "rs_missing_fallback",
                            self.onu_id,
                            self.port_id,
                            str(exc),
                        )
                    self._start_full_kex(tier_queue=4, is_refresh=False)
                    return
                except ResumeError as exc:
                    if self.on_security_event:
                        self.on_security_event(
                            "rollback_rejected", self.onu_id, self.port_id, str(exc)
                        )
                    self._start_full_kex(tier_queue=4, is_refresh=False)
                    return
                resp_bytes = resp.to_bytes()
            else:
                if self._fast_rs is None or self.clock.now >= self.rs_expiry:
                    self._start_full_kex(tier_queue=4, is_refresh=False)
                    return
                resp_len = self.bench.msg_sizes["resume"]["resp_bytes"]
                resp_bytes = _make_fast_wire_bytes(0x12, self.onu_id, resp_len)

            self._in_flight = True
            self.channel.send(
                onu_id=self.onu_id,
                port_id=self.port_id,
                direction="up",
                msg_type="RESUME_RESP",
                raw_bytes=resp_bytes,
                tier_queue=tier_queue,
                deliver_cb=lambda b: (
                    self.on_olt_receive(self.onu_id, "RESUME_RESP", b)
                    if self.on_olt_receive
                    else None
                ),
            )
            # Arm jittered timeout in case RESUME_RESP or RESUME_ACK is lost
            self._arm_resume_timeout()

        self.clock.schedule(cpu_cost, _after_cpu)

    def _arm_resume_timeout(self) -> None:
        if self._timeout_ev is not None:
            self._timeout_ev.cancelled = True
        jitter = 1.0 + self.rng.uniform(-self.policy.qrevive_jitter, self.policy.qrevive_jitter)
        # RESUME is tiny and OLT-paced: short base timeout, adaptive to the current backlog
        delay = min(self.policy.qrevive_max_backoff_s, self._resume_backoff_s * jitter)
        delay = max(delay, 2.0 * self.channel.estimated_queue_delay_s(int(self.tier)) + self.policy.qrevive_resume_timeout_s)
        attempt = self._attempt_id

        def _on_timeout() -> None:
            if self.state == "offline" or self.state == "encrypted" or not self._in_flight or attempt != self._attempt_id:
                return
            self.retries += 1
            self.state = "congested"
            self._resume_backoff_s = min(self.policy.qrevive_max_backoff_s, self._resume_backoff_s * 1.6)
            # Re-arm timeout before re-signaling OLT so consecutive drops still recover
            self._arm_resume_timeout()
            if self.on_onu_online_signal is not None:
                self.on_onu_online_signal(self)

        self._timeout_ev = self.clock.schedule(delay, _on_timeout)

    def receive_resume_ack(self, raw: bytes) -> None:
        """Handle RESUME_ACK from OLT, ratify RS ratchet, activate key."""
        if self.state == "offline":
            return
        if self._timeout_ev is not None:
            self._timeout_ev.cancelled = True
            self._timeout_ev = None

        cpu_cost = self._onu_resume_cpu_s()

        def _after_cpu() -> None:
            if self.state == "offline":
                return
            self._in_flight = False
            if self.real_crypto:
                ack = ResumeAck.from_bytes(raw)
                try:
                    res = self.resume_state.handle_ack(ack)
                except ResumeError as exc:
                    if self.on_security_event:
                        self.on_security_event(
                            "mac_failure", self.onu_id, self.port_id, str(exc)
                        )
                    self._start_full_kex(tier_queue=4, is_refresh=False)
                    return
                session_key = res.session_key
                self.epoch = res.epoch
            else:
                self.epoch += 1
                self._fast_rs = hkdf_sha256(
                    self._fast_rs or b"\x00" * 32,
                    salt=None,
                    info=b"ratchet",
                    length=32,
                )
                session_key = self._fast_rs[:16]
                self._fast_session_key = session_key

            self.last_method = "resume"
            self.state = "encrypted"
            self.encrypted_at = self.clock.now
            if self.power_up_at is not None:
                self.recovery_latency_s = self.encrypted_at - self.power_up_at
            self.dataplane.activate_immediately(
                onu_id=self.onu_id,
                session_key=session_key,
                epoch=self.epoch,
                method="resume",
            )
            if self.on_encrypted is not None:
                self.on_encrypted(self)

        self.clock.schedule(cpu_cost, _after_cpu)
