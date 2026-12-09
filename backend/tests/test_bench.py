"""Milestone 2 tests: benchmark output and params.json schema."""

from __future__ import annotations

import json
from pathlib import Path

from bench.run_bench import DEFAULT_PARAMS_PATH, run_benchmark


def test_params_json_exists_and_valid(tmp_path: Path) -> None:
    params_path = DEFAULT_PARAMS_PATH
    if not params_path.exists():
        run_benchmark(runs=100, output_path=params_path)

    data = json.loads(params_path.read_text(encoding="utf-8"))
    assert data["runs_per_op"] >= 100
    assert "machine" in data and data["machine"]["cpu_count"] >= 1
    assert data["pqc_library"]["mlkem_ek_bytes"] == 1184
    assert data["pqc_library"]["mlkem_ct_bytes"] == 1088

    for key in (
        "mlkem768_keygen",
        "mlkem768_encaps",
        "mlkem768_decaps",
        "x25519_keygen_exchange",
        "hkdf_sha256",
        "hmac_sha256",
        "aes128_ctr_1kb",
    ):
        assert data["timings"][key]["median_s"] > 0

    sizes = data["message_sizes_bytes"]
    assert sizes["full_kex_hybrid_psk"]["total_bytes"] > sizes["full_kex_classical_psk"]["total_bytes"]
    assert sizes["resume"]["total_bytes"] < sizes["full_kex_hybrid_psk"]["total_bytes"]

    # Also test writing to a custom path with small runs
    custom = tmp_path / "params_small.json"
    out = run_benchmark(runs=20, output_path=custom)
    assert custom.exists()
    assert out["runs_per_op"] == 20
