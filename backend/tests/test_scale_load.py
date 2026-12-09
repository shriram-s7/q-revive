"""Milestone 10 scale & key-activation tests (10k real-crypto and 50k fast-mode)."""

from __future__ import annotations

import time

from backend.crypto import FullKexMode
from backend.emu.dataplane import DataPlaneEngine
from backend.scenarios import DualScenarioRunner, ScenarioName


def test_key_activation_at_future_frame_counter() -> None:
    dp = DataPlaneEngine()
    dp.register_onu("onu-test")
    k0 = b"\x10" * 16
    k1 = b"\x20" * 16

    # Frame 1 without key -> held
    assert dp.send_sample_frame(onu_id="onu-test", port_id=0, sim_time=0.1, real_crypto=True) is False
    assert dp.packets_held_no_key == 1

    # Activate k0 immediately
    dp.activate_immediately(onu_id="onu-test", session_key=k0, epoch=0, method="full_kex_hybrid")
    assert dp.send_sample_frame(onu_id="onu-test", port_id=0, sim_time=0.2, real_crypto=True) is True
    assert dp.onus["onu-test"].current_key == k0

    # Schedule k1 at future frame (+3 frames: frame_counter is 2 -> activates at frame 5)
    act_frame = dp.schedule_key_activation(
        onu_id="onu-test", session_key=k1, epoch=1, method="resume", lead_frames=3
    )
    assert act_frame == 5

    # Frames 3 and 4 stay on old key k0
    assert dp.send_sample_frame(onu_id="onu-test", port_id=0, sim_time=0.3, real_crypto=True) is True
    assert dp.onus["onu-test"].current_key == k0
    assert dp.send_sample_frame(onu_id="onu-test", port_id=0, sim_time=0.4, real_crypto=True) is True
    assert dp.onus["onu-test"].current_key == k0

    # Frame 5 switches cleanly to k1
    assert dp.send_sample_frame(onu_id="onu-test", port_id=0, sim_time=0.5, real_crypto=True) is True
    assert dp.onus["onu-test"].current_key == k1
    assert dp.packets_decrypt_failed == 0


def test_load_10k_onus_real_crypto() -> None:
    t0 = time.perf_counter()
    runner = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=10_000,
        seed=100,
        snapshot_interval_s=1.0,
        max_sim_time_s=300.0,
    )
    res = runner.run()
    elapsed = time.perf_counter() - t0
    print(
        f"\n[LOAD 10k real-crypto] wall={elapsed:.2f}s | "
        f"Naive={res.naive_metrics.pct_encrypted}% (retries={res.naive_metrics.total_retries}) vs "
        f"Q-Revive={res.qrevive_metrics.pct_encrypted}% (T100={res.qrevive_metrics.t100_s}s, Tier1={res.qrevive_metrics.tier1_t100_s}s)"
    )
    assert res.fast_mode is False
    assert res.sampled_real_crypto_onus == 10_000
    assert res.qrevive_metrics.pct_encrypted == 100.0
    assert res.qrevive_metrics.t100_s is not None
    assert res.qrevive_metrics.pct_encrypted > res.naive_metrics.pct_encrypted
    assert res.qrevive_metrics.packets_decrypt_failed == 0


def test_load_50k_onus_fast_mode_with_sampled_real_crypto() -> None:
    t0 = time.perf_counter()
    runner = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=50_000,
        seed=500,
        snapshot_interval_s=1.0,
        max_sim_time_s=120.0,
    )
    res = runner.run()
    elapsed = time.perf_counter() - t0
    print(
        f"\n[LOAD 50k fast-mode] wall={elapsed:.2f}s | "
        f"Naive={res.naive_metrics.pct_encrypted}% (retries={res.naive_metrics.total_retries}) vs "
        f"Q-Revive={res.qrevive_metrics.pct_encrypted}% (T100={res.qrevive_metrics.t100_s}s, Tier1={res.qrevive_metrics.tier1_t100_s}s) | "
        f"real_sample={res.sampled_real_crypto_onus}"
    )
    assert res.fast_mode is True
    assert res.sampled_real_crypto_onus == 500
    assert res.qrevive_metrics.pct_encrypted == 100.0
    assert res.qrevive_metrics.t100_s is not None
    assert res.qrevive_metrics.pct_encrypted > res.naive_metrics.pct_encrypted
    assert res.qrevive_metrics.packets_verified_ok > 0
    assert res.qrevive_metrics.packets_decrypt_failed == 0

    # Verify all 500 sampled real-crypto ONUs perform end-to-end AES-128-CTR decryption cleanly
    sampled = [o for o in runner.qrevive.onu_list if o.real_crypto]
    assert len(sampled) == 500
    for o in sampled:
        ok = runner.qrevive.dataplane.send_sample_frame(
            onu_id=o.onu_id,
            port_id=o.port_id,
            sim_time=res.qrevive_metrics.sim_time_s + 0.1,
            real_crypto=True,
        )
        assert ok is True
    assert runner.qrevive.dataplane.packets_decrypt_failed == 0
