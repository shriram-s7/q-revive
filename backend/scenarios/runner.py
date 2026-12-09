"""Dual-OLT side-by-side deterministic scenario runner (Naive vs Q-Revive)."""

from __future__ import annotations

import math
import random
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from backend.attacker import (
    FutureQuantumOracle,
    PassiveFibreTap,
    SealedX25519DebugStore,
)
from backend.controller.policies import PolicyConfig, get_model_assumptions
from backend.controller.rs_store import RsStore
from backend.crypto import AuthMode, FullKexMode
from backend.emu.olt import OltNode, SimulationMetrics
from backend.emu.params import BenchParams
from backend.scenarios.scenarios import ScenarioName


@dataclass
class DualRunResult:
    scenario: str
    kex_mode: str
    num_onus: int
    seed: int
    fast_mode: bool
    sampled_real_crypto_onus: int
    naive_metrics: SimulationMetrics
    qrevive_metrics: SimulationMetrics
    timeline: list[dict[str, Any]]
    topology: list[dict[str, Any]]
    assumptions: list[dict[str, Any]]
    security_events: list[dict[str, Any]]
    inspector_traces: dict[str, dict[str, list[dict[str, Any]]]]
    attacker_summary: Optional[dict[str, Any]] = None

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "kex_mode": self.kex_mode,
            "num_onus": self.num_onus,
            "seed": self.seed,
            "fast_mode": self.fast_mode,
            "sampled_real_crypto_onus": self.sampled_real_crypto_onus,
            "naive": asdict(self.naive_metrics),
            "qrevive": asdict(self.qrevive_metrics),
            "security_events_count": len(self.security_events),
        }


class DualScenarioRunner:
    """Runs Naive and Q-Revive OLTs side-by-side with identical seed & topology."""

    def __init__(
        self,
        *,
        scenario: ScenarioName | str = ScenarioName.FULL_BLACKOUT,
        kex_mode: FullKexMode | str = FullKexMode.HYBRID,
        auth_mode: AuthMode = AuthMode.PSK,
        num_onus: int = 1024,
        seed: int = 42,
        policy: Optional[PolicyConfig] = None,
        bench: Optional[BenchParams] = None,
        rs_db_path: str | Path = ":memory:",
        tap_port_id: Optional[int] = 0,
        snapshot_interval_s: float = 0.25,
        max_sim_time_s: float = 180.0,
        run_deferred_refresh_window_s: float = 0.0,
    ) -> None:
        self.scenario = ScenarioName(scenario)
        self.kex_mode = FullKexMode(kex_mode)
        self.auth_mode = auth_mode
        self.num_onus = num_onus
        self.seed = seed
        self.policy = policy or PolicyConfig()
        self.bench = bench or BenchParams.load()
        self.rs_store = RsStore(rs_db_path)
        self.tap_port_id = tap_port_id
        self.snapshot_interval_s = snapshot_interval_s
        self.max_sim_time_s = max_sim_time_s
        self.run_deferred_refresh_window_s = run_deferred_refresh_window_s

        # Shared attacker tap + sealed debug store (on Q-Revive / tapped segment)
        self.tap = PassiveFibreTap(target_port_id=tap_port_id, recording=True)
        self.debug_store = SealedX25519DebugStore()

        self.naive = OltNode(
            sim_mode="naive",
            kex_mode=self.kex_mode,
            auth_mode=self.auth_mode,
            num_onus=num_onus,
            seed=seed,
            policy=self.policy,
            bench=self.bench,
            rs_store=None,
        )
        self.qrevive = OltNode(
            sim_mode="qrevive",
            kex_mode=self.kex_mode,
            auth_mode=self.auth_mode,
            num_onus=num_onus,
            seed=seed,
            policy=self.policy,
            bench=self.bench,
            rs_store=self.rs_store,
        )

        # Inspector trace buffer (cap at first 160 ONUs + all Tier 1 ONUs to keep payload lean)
        self._inspected_ids: set[str] = {
            o.onu_id
            for o in self.qrevive.onu_list
            if o.idx < 160 or int(o.tier) == 1
        }
        self._traces_naive: dict[str, list[dict[str, Any]]] = {}
        self._traces_qrevive: dict[str, list[dict[str, Any]]] = {}
        self._pulses_naive: list[dict[str, Any]] = []
        self._pulses_qrevive: list[dict[str, Any]] = []

        self._wire_hooks()

    def _wire_hooks(self) -> None:
        def _make_pkt_cb(
            side: str,
            traces: dict[str, list[dict[str, Any]]],
            pulses: list[dict[str, Any]],
        ) -> Callable[[float, str, int, str, str, bytes, int, bool], None]:
            def _cb(
                t: float,
                onu_id: str,
                port_id: int,
                direction: str,
                msg_type: str,
                raw: bytes,
                num_frames: int,
                dropped: bool,
            ) -> None:
                if onu_id in self._inspected_ids:
                    arr = traces.setdefault(onu_id, [])
                    if len(arr) < 40:
                        arr.append(
                            {
                                "time": round(t, 4),
                                "side": side,
                                "direction": direction,
                                "msg_type": msg_type,
                                "size_bytes": len(raw),
                                "num_frames": num_frames,
                                "dropped": dropped,
                                "hex_preview": raw[:32].hex(),
                            }
                        )
                if len(pulses) < 80:
                    pulses.append(
                        {
                            "onu_id": onu_id,
                            "port_id": port_id,
                            "direction": direction,
                            "msg_type": msg_type,
                            "size_bytes": len(raw),
                            "dropped": dropped,
                        }
                    )

            return _cb

        self.naive.channel.on_packet_event = _make_pkt_cb(
            "naive", self._traces_naive, self._pulses_naive
        )
        self.qrevive.channel.on_packet_event = _make_pkt_cb(
            "qrevive", self._traces_qrevive, self._pulses_qrevive
        )

        # Wire Attacker tap + sealed debug X25519 store on both sides when tapping
        self.naive.channel.on_wire_tap = self.tap.record_control
        self.naive.dataplane.tap_callback = self.tap.record_data_packet
        self.naive.on_debug_x25519_olt = self.debug_store.record_olt_x25519
        self.naive.on_debug_x25519_onu = self.debug_store.record_onu_x25519

        self.qrevive.channel.on_wire_tap = self.tap.record_control
        self.qrevive.dataplane.tap_callback = self.tap.record_data_packet
        self.qrevive.on_debug_x25519_olt = self.debug_store.record_olt_x25519
        self.qrevive.on_debug_x25519_onu = self.debug_store.record_onu_x25519

    def _setup_scenario(self) -> float:
        """Apply scenario initial state & power schedule; returns min expected end time."""
        outage_rng = random.Random(self.seed + 2026)
        run_real_pre = self.num_onus <= 500 or self.scenario in (
            ScenarioName.ATTACKER_RUN,
            ScenarioName.ATTACK_REPLAY,
            ScenarioName.OLT_REBOOT,
        )
        # Only run real pre-kex on port 0 for large attacker/replay runs so it stays fast
        if self.scenario in (ScenarioName.ATTACKER_RUN, ScenarioName.ATTACK_REPLAY) and self.num_onus > 500:
            run_real_pre = False

        if self.scenario == ScenarioName.MASS_FIRST_JOIN:
            for onu in self.naive.onu_list:
                onu.wipe_rs()
            for onu in self.qrevive.onu_list:
                onu.wipe_rs()
            # Power up all ONUs with 0-3 s spread
            for i in range(self.num_onus):
                t_up = outage_rng.uniform(0.05, 3.0)
                self.naive.onu_list[i].power_up(at_time=t_up)
                self.qrevive.onu_list[i].power_up(at_time=t_up)
            return 3.5

        # Provision steady-state RS before outage
        self.naive.provision_steady_state(run_real_pre_kex=run_real_pre)
        self.qrevive.provision_steady_state(run_real_pre_kex=run_real_pre)

        if self.scenario == ScenarioName.PARTIAL_BLACKOUT:
            target_port = self.tap_port_id if self.tap_port_id is not None else 0
            for i in range(self.num_onus):
                n_onu = self.naive.onu_list[i]
                q_onu = self.qrevive.onu_list[i]
                if n_onu.port_id == target_port:
                    n_onu.power_down()
                    q_onu.power_down()
                    t_up = outage_rng.uniform(0.05, 3.0)
                    n_onu.power_up(at_time=t_up)
                    q_onu.power_up(at_time=t_up)
            return 3.5

        if self.scenario == ScenarioName.OLT_REBOOT:
            for i in range(self.num_onus):
                self.naive.onu_list[i].power_down()
                self.qrevive.onu_list[i].power_down()
            # OLT reboots at t=0.1s and restores RS from controller SQLite DB
            self.qrevive.clock.schedule_at(0.1, self.qrevive.reboot_and_restore_from_db)
            for i in range(self.num_onus):
                t_up = outage_rng.uniform(0.25, 3.25)
                self.naive.onu_list[i].power_up(at_time=t_up)
                self.qrevive.onu_list[i].power_up(at_time=t_up)
            return 3.5

        if self.scenario == ScenarioName.FLAPPING_POWER:
            # Wave 1: outage -> restore 0.05..2.5s; Wave 2: second drop at 4.5s -> restore 5.5..8.5s
            for i in range(self.num_onus):
                n_onu = self.naive.onu_list[i]
                q_onu = self.qrevive.onu_list[i]
                n_onu.power_down()
                q_onu.power_down()
                t1 = outage_rng.uniform(0.05, 2.5)
                t_drop = outage_rng.uniform(4.2, 5.0)
                t2 = t_drop + outage_rng.uniform(0.5, 3.0)
                n_onu.power_up(at_time=t1)
                q_onu.power_up(at_time=t1)
                n_onu.clock.schedule_at(t_drop, n_onu.power_down)
                q_onu.clock.schedule_at(t_drop, q_onu.power_down)
                n_onu.power_up(at_time=t2)
                q_onu.power_up(at_time=t2)
            return 9.5

        # FULL_BLACKOUT / ATTACK_REPLAY / ATTACKER_RUN: all ONUs lose power -> 0-3s spread
        for i in range(self.num_onus):
            self.naive.onu_list[i].power_down()
            self.qrevive.onu_list[i].power_down()
            t_up = outage_rng.uniform(0.05, 3.0)
            self.naive.onu_list[i].power_up(at_time=t_up)
            self.qrevive.onu_list[i].power_up(at_time=t_up)
        return 3.5

    def _topology_snapshot(self) -> list[dict[str, Any]]:
        # Downsample topology coordinates only if > 10k? No, PixiJS handles 10k-50k dots;
        # keep compact tuples/dicts for all ONUs (up to 10k in UI, or full list).
        return [
            {
                "id": o.onu_id,
                "idx": o.idx,
                "port": o.port_id,
                "tier": int(o.tier),
                "x": round(o.x, 4),
                "y": round(o.y, 4),
            }
            for o in self.qrevive.onu_list
        ]

    def _step_dataplane_traffic(self, olt: OltNode, sim_t: float) -> None:
        """Send periodic AES-128-CTR traffic sample on a deterministic slice of ONUs."""
        if not olt.onu_list:
            return
        step = max(1, len(olt.onu_list) // 32)
        offset = int(sim_t * 10) % step
        for idx in range(offset, len(olt.onu_list), step):
            onu = olt.onu_list[idx]
            olt.dataplane.send_sample_frame(
                onu_id=onu.onu_id,
                port_id=onu.port_id,
                sim_time=sim_t,
                real_crypto=onu.real_crypto,
            )

    def run(
        self,
        *,
        on_snapshot: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> DualRunResult:
        """Execute both OLTs deterministically across timeline ticks until completion."""
        if self.scenario == ScenarioName.ATTACKER_RUN:
            return self._run_attacker_scenario(on_snapshot=on_snapshot)

        min_end_t = self._setup_scenario()
        timeline: list[dict[str, Any]] = []
        t = 0.0
        replay_injected = False
        prev_sec_idx = 0

        # Track state changes per ONU for compact WebSocket/Replay frames
        prev_n_states = ["offline"] * self.num_onus
        prev_q_states = ["offline"] * self.num_onus

        while t <= self.max_sim_time_s:
            t = round(t + self.snapshot_interval_s, 4)
            self.naive.clock.run_until(t)
            self.qrevive.clock.run_until(t)

            # Periodic data-plane frames (demonstrates packets held vs verified OK)
            self._step_dataplane_traffic(self.naive, t)
            self._step_dataplane_traffic(self.qrevive, t)

            # In ATTACK_REPLAY scenario, replay captured RESUME_RESP messages once Q-Revive completes
            if (
                self.scenario == ScenarioName.ATTACK_REPLAY
                and not replay_injected
                and t >= min_end_t
                and self.qrevive.captured_resume_resps
            ):
                replay_injected = True
                for cid, raw in self.qrevive.captured_resume_resps[:10]:
                    self.qrevive.inject_replay_resume_resp(cid, raw)

            n_mps, n_bps = self.naive.channel.sample_rates()
            q_mps, q_bps = self.qrevive.channel.sample_rates()
            n_cpu = self.naive.cpu_pool.sample_utilization_pct()
            q_cpu = self.qrevive.cpu_pool.sample_utilization_pct()

            n_deltas: list[list[Any]] = []
            q_deltas: list[list[Any]] = []
            for idx in range(self.num_onus):
                ns = self.naive.onu_list[idx].state
                if ns != prev_n_states[idx]:
                    prev_n_states[idx] = ns
                    n_deltas.append([idx, ns])
                qs = self.qrevive.onu_list[idx].state
                if qs != prev_q_states[idx]:
                    prev_q_states[idx] = qs
                    q_deltas.append([idx, qs])

            new_sec = self.qrevive.security_events[prev_sec_idx:]
            prev_sec_idx = len(self.qrevive.security_events)

            frame = {
                "t": t,
                "naive": {
                    **asdict(self.naive.snapshot_metrics()),
                    "mps": round(n_mps, 1),
                    "bps": round(n_bps, 1),
                    "cpu_pct": round(n_cpu, 1),
                    "deltas": n_deltas,
                    "pulses": self._pulses_naive[:40],
                },
                "qrevive": {
                    **asdict(self.qrevive.snapshot_metrics()),
                    "mps": round(q_mps, 1),
                    "bps": round(q_bps, 1),
                    "cpu_pct": round(q_cpu, 1),
                    "deltas": q_deltas,
                    "pulses": self._pulses_qrevive[:40],
                },
                "security_events": new_sec,
            }
            self._pulses_naive.clear()
            self._pulses_qrevive.clear()
            timeline.append(frame)
            if on_snapshot is not None:
                on_snapshot(frame)

            if (
                t >= min_end_t
                and self.naive.all_encrypted()
                and self.qrevive.all_encrypted()
                and (self.scenario != ScenarioName.ATTACK_REPLAY or replay_injected)
            ):
                break

        # Optional post-recovery deferred PQC refresh window evaluation
        if self.run_deferred_refresh_window_s > 0.0:
            self.qrevive.clock.run_until(t + self.run_deferred_refresh_window_s)

        return DualRunResult(
            scenario=self.scenario.value,
            kex_mode=self.kex_mode.value,
            num_onus=self.num_onus,
            seed=self.seed,
            fast_mode=self.qrevive.fast_mode,
            sampled_real_crypto_onus=self.qrevive.sampled_real_crypto_count,
            naive_metrics=self.naive.snapshot_metrics(),
            qrevive_metrics=self.qrevive.snapshot_metrics(),
            timeline=timeline,
            topology=self._topology_snapshot(),
            assumptions=get_model_assumptions(self.policy, self.bench.raw),
            security_events=list(self.qrevive.security_events),
            inspector_traces={
                "naive": self._traces_naive,
                "qrevive": self._traces_qrevive,
            },
        )

    def _run_attacker_scenario(
        self,
        *,
        on_snapshot: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> DualRunResult:
        """Specialized Harvest-Now-Decrypt-Later run: captures Classical, Hybrid, and Resumed sessions on port 0."""
        # Standard dual blackout run first (with Hybrid PQC on Q-Revive + Classical on Naive if desired,
        # or explicit tapped port-0 sessions of all 3 types).
        # Let's make Naive run Classical FULL_KEX and Q-Revive run Hybrid + RESUME so the passive tap
        # on port 0 legitimately harvests all three session types in one unified run!
        self.naive.kex_mode = FullKexMode.CLASSICAL
        for o in self.naive.onu_list:
            o.kex_mode = FullKexMode.CLASSICAL

        outage_rng = random.Random(self.seed + 2026)
        # Pre-provision Q-Revive port 0 ONUs using REAL hybrid FULL_KEX so RESUME has real hybrid root
        port0_q = [o for o in self.qrevive.onu_list if o.port_id == 0]
        other_q = [o for o in self.qrevive.onu_list if o.port_id != 0]
        self.qrevive.provision_steady_state(onus=port0_q, run_real_pre_kex=True)
        self.qrevive.provision_steady_state(onus=other_q, run_real_pre_kex=False)

        # Also make a handful of port 0 Q-Revive ONUs have missing RS so they perform fresh Hybrid FULL_KEX during recovery!
        for o in port0_q[:4]:
            o.wipe_rs()

        # Power cycle all ONUs
        for i in range(self.num_onus):
            self.naive.onu_list[i].power_down()
            self.qrevive.onu_list[i].power_down()
            t_up = outage_rng.uniform(0.05, 3.0)
            self.naive.onu_list[i].power_up(at_time=t_up)
            self.qrevive.onu_list[i].power_up(at_time=t_up)

        timeline: list[dict[str, Any]] = []
        t = 0.0
        prev_n_states = ["offline"] * self.num_onus
        prev_q_states = ["offline"] * self.num_onus

        while t <= self.max_sim_time_s:
            t = round(t + self.snapshot_interval_s, 4)
            self.naive.clock.run_until(t)
            self.qrevive.clock.run_until(t)

            # Send sample data-plane frames on port 0 (the tapped fibre segment!)
            for o in self.naive.onu_list[:16]:
                self.naive.dataplane.send_sample_frame(
                    onu_id=o.onu_id, port_id=o.port_id, sim_time=t, real_crypto=o.real_crypto
                )
            for o in port0_q[:16]:
                self.qrevive.dataplane.send_sample_frame(
                    onu_id=o.onu_id, port_id=o.port_id, sim_time=t, real_crypto=o.real_crypto
                )

            n_mps, n_bps = self.naive.channel.sample_rates()
            q_mps, q_bps = self.qrevive.channel.sample_rates()
            n_cpu = self.naive.cpu_pool.sample_utilization_pct()
            q_cpu = self.qrevive.cpu_pool.sample_utilization_pct()

            n_deltas = [
                [i, self.naive.onu_list[i].state]
                for i in range(self.num_onus)
                if self.naive.onu_list[i].state != prev_n_states[i]
            ]
            for i, s in n_deltas:
                prev_n_states[i] = s
            q_deltas = [
                [i, self.qrevive.onu_list[i].state]
                for i in range(self.num_onus)
                if self.qrevive.onu_list[i].state != prev_q_states[i]
            ]
            for i, s in q_deltas:
                prev_q_states[i] = s

            frame = {
                "t": t,
                "naive": {
                    **asdict(self.naive.snapshot_metrics()),
                    "mps": round(n_mps, 1),
                    "bps": round(n_bps, 1),
                    "cpu_pct": round(n_cpu, 1),
                    "deltas": n_deltas,
                    "pulses": self._pulses_naive[:40],
                },
                "qrevive": {
                    **asdict(self.qrevive.snapshot_metrics()),
                    "mps": round(q_mps, 1),
                    "bps": round(q_bps, 1),
                    "cpu_pct": round(q_cpu, 1),
                    "deltas": q_deltas,
                    "pulses": self._pulses_qrevive[:40],
                },
                "security_events": [],
            }
            self._pulses_naive.clear()
            self._pulses_qrevive.clear()
            timeline.append(frame)
            if on_snapshot is not None:
                on_snapshot(frame)

            if t >= 3.5 and self.naive.all_encrypted() and self.qrevive.all_encrypted():
                break

        oracle = FutureQuantumOracle(self.tap, self.debug_store)
        oracle_results = oracle.analyze()
        attacker_summary = {
            "oracle_label": oracle.LABEL,
            "tap": self.tap.stats(),
            "results": [r.to_dict() for r in oracle_results],
            "decrypted_count": sum(1 for r in oracle_results if r.status == "DECRYPTED"),
            "locked_count": sum(1 for r in oracle_results if r.status == "LOCKED"),
        }

        return DualRunResult(
            scenario=self.scenario.value,
            kex_mode="hybrid_vs_classical",
            num_onus=self.num_onus,
            seed=self.seed,
            fast_mode=self.qrevive.fast_mode,
            sampled_real_crypto_onus=self.qrevive.sampled_real_crypto_count,
            naive_metrics=self.naive.snapshot_metrics(),
            qrevive_metrics=self.qrevive.snapshot_metrics(),
            timeline=timeline,
            topology=self._topology_snapshot(),
            assumptions=get_model_assumptions(self.policy, self.bench.raw),
            security_events=list(self.qrevive.security_events),
            inspector_traces={
                "naive": self._traces_naive,
                "qrevive": self._traces_qrevive,
            },
            attacker_summary=attacker_summary,
        )
