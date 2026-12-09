"""End-to-end expectations for every headline scenario (what the demo and slides claim)."""

import pytest

from backend.scenarios import DualScenarioRunner


def _run(scenario: str, kex: str, n: int) -> dict:
    return DualScenarioRunner(scenario=scenario, kex_mode=kex, num_onus=n, seed=42).run().to_summary_dict()


def test_hybrid_blackout_qrevive_beats_naive_storm():
    s = _run("full_blackout", "hybrid", 1024)
    nv, q = s["naive"], s["qrevive"]
    assert nv["pct_encrypted"] == 100.0 and q["pct_encrypted"] == 100.0
    assert q["t100_s"] * 5 < nv["t100_s"], "Q-Revive must recover >5x faster under PQC"
    assert q["tier1_t100_s"] < 4.0, "Tier-1 (hospitals/emergency) must be back within ~4 s"
    assert q["bytes_sent"] * 5 < nv["bytes_sent"]


def test_classical_blackout_no_regression():
    s = _run("full_blackout", "classical", 1024)
    nv, q = s["naive"], s["qrevive"]
    assert q["t95_s"] <= nv["t95_s"]
    assert q["t100_s"] <= nv["t100_s"] * 1.1
    assert q["tier1_t100_s"] < nv["tier1_t100_s"]


@pytest.mark.parametrize("scenario,n", [("olt_reboot", 512), ("flapping_power", 1024)])
def test_resilience_scenarios(scenario, n):
    s = _run(scenario, "hybrid", n)
    assert s["qrevive"]["pct_encrypted"] == 100.0
    assert s["qrevive"]["t100_s"] * 3 < s["naive"]["t100_s"]


def test_mass_first_join_prioritises_tier1():
    # No stored secrets: every modem needs a full PQC handshake; Q-Revive cannot resume,
    # but must still bring Tier-1 back first and half the fleet back faster.
    s = _run("mass_first_join", "hybrid", 512)
    assert s["qrevive"]["pct_encrypted"] == 100.0
    assert s["qrevive"]["tier1_t100_s"] * 5 < s["naive"]["tier1_t100_s"]
    assert s["qrevive"]["t50_s"] < s["naive"]["t50_s"]
