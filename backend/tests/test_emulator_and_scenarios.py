"""Milestones 3, 4, 5 & 9a tests: emulator, Q-Revive policy, SQLite RS store, scenarios, attacker oracle."""

from __future__ import annotations

from pathlib import Path

from backend.attacker import FutureQuantumOracle, PassiveFibreTap, SealedX25519DebugStore
from backend.controller import PolicyConfig, RsStore
from backend.crypto import FullKexMode
from backend.scenarios import DualScenarioRunner, ScenarioName


def test_naive_vs_qrevive_classical_and_hybrid_full_blackout() -> None:
    res_cls = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.CLASSICAL,
        num_onus=256,
        seed=101,
    ).run()
    res_hyb = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=256,
        seed=101,
    ).run()

    assert res_cls.naive_metrics.pct_encrypted == 100.0
    assert res_cls.qrevive_metrics.pct_encrypted == 100.0
    assert res_hyb.naive_metrics.pct_encrypted == 100.0
    assert res_hyb.qrevive_metrics.pct_encrypted == 100.0

    # PQC makes Naive significantly heavier in bytes than Classical Naive
    assert res_hyb.naive_metrics.bytes_sent > res_cls.naive_metrics.bytes_sent * 5
    # Q-Revive sends drastically fewer bytes than Naive Hybrid and completes faster with fewer retries
    assert res_hyb.qrevive_metrics.bytes_sent < res_hyb.naive_metrics.bytes_sent / 5
    assert res_hyb.qrevive_metrics.t100_s <= res_hyb.naive_metrics.t100_s
    assert res_hyb.qrevive_metrics.tier1_t100_s is not None
    assert res_hyb.qrevive_metrics.tier1_t100_s <= res_hyb.qrevive_metrics.t100_s
    assert res_hyb.qrevive_metrics.packets_verified_ok > 0
    assert res_hyb.qrevive_metrics.packets_decrypt_failed == 0


def test_determinism_same_seed_identical_metrics() -> None:
    r1 = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=192,
        seed=777,
    ).run()
    r2 = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=192,
        seed=777,
    ).run()

    assert r1.naive_metrics == r2.naive_metrics
    assert r1.qrevive_metrics == r2.qrevive_metrics
    assert len(r1.timeline) == len(r2.timeline)


def test_deferred_pqc_refresh_replaces_rs() -> None:
    policy = PolicyConfig(refresh_window_s=30.0)
    res = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=64,
        seed=55,
        policy=policy,
        run_deferred_refresh_window_s=60.0,
    ).run()
    assert res.qrevive_metrics.deferred_refreshes_completed == 64


def test_olt_reboot_restores_rs_from_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "controller.db"
    res = DualScenarioRunner(
        scenario=ScenarioName.OLT_REBOOT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=19,
        policy=PolicyConfig(loss_prob=0.0),
        rs_db_path=db_file,
    ).run()

    assert db_file.exists()
    assert res.qrevive_metrics.pct_encrypted == 100.0
    # After reboot, Q-Revive still used RESUME (epoch incremented to 1 in SQLite)
    store = RsStore(db_file)
    rows = store.load_all()
    assert len(rows) == 128
    assert all(row.epoch >= 1 and row.last_method == "resume" for row in rows.values())
    store.close()


def test_partial_blackout_flapping_mass_first_join_and_replay() -> None:
    r_part = DualScenarioRunner(
        scenario=ScenarioName.PARTIAL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=192,
        seed=21,
    ).run()
    assert r_part.qrevive_metrics.pct_encrypted == 100.0

    r_flap = DualScenarioRunner(
        scenario=ScenarioName.FLAPPING_POWER,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=22,
    ).run()
    assert r_flap.qrevive_metrics.pct_encrypted == 100.0

    r_join = DualScenarioRunner(
        scenario=ScenarioName.MASS_FIRST_JOIN,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=23,
    ).run()
    assert r_join.qrevive_metrics.pct_encrypted == 100.0

    r_rep = DualScenarioRunner(
        scenario=ScenarioName.ATTACK_REPLAY,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=24,
    ).run()
    assert r_rep.qrevive_metrics.pct_encrypted == 100.0
    replay_events = [e for e in r_rep.security_events if e["event_type"] == "replay_rejected"]
    assert len(replay_events) >= 1


def test_attacker_oracle_classical_decrypts_hybrid_and_resume_stay_locked() -> None:
    res = DualScenarioRunner(
        scenario=ScenarioName.ATTACKER_RUN,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=33,
    ).run()
    assert res.attacker_summary is not None
    results = res.attacker_summary["results"]
    classical = [r for r in results if r["method"] == "full_kex_classical"]
    hybrid = [r for r in results if r["method"] == "full_kex_hybrid"]
    resumed = [r for r in results if r["method"] == "resume"]

    assert len(classical) > 0
    assert len(hybrid) > 0
    assert len(resumed) > 0

    assert all(r["status"] == "DECRYPTED" and r["recovered_plaintext"] for r in classical)
    assert all(r["status"] == "LOCKED" and r["recovered_plaintext"] is None for r in hybrid)
    assert all(r["status"] == "LOCKED" and r["recovered_plaintext"] is None for r in resumed)
