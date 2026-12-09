"""Loader for benchmarked cryptographic parameters (`bench/params.json`)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bench.run_bench import DEFAULT_PARAMS_PATH, run_benchmark


@dataclass(frozen=True)
class BenchParams:
    raw: dict[str, Any]
    mlkem_keygen_s: float
    mlkem_encaps_s: float
    mlkem_decaps_s: float
    x25519_keygen_s: float
    x25519_exchange_s: float
    x25519_keygen_exchange_s: float
    hkdf_s: float
    hmac_s: float
    aes_ctr_1kb_s: float
    mldsa_sign_s: float
    mldsa_verify_s: float
    msg_sizes: dict[str, dict[str, int]]

    @classmethod
    def load(cls, path: Path = DEFAULT_PARAMS_PATH) -> BenchParams:
        if not path.exists():
            run_benchmark(runs=200, output_path=path)
        data = json.loads(path.read_text(encoding="utf-8"))
        t = data["timings"]
        return cls(
            raw=data,
            mlkem_keygen_s=float(t["mlkem768_keygen"]["median_s"]),
            mlkem_encaps_s=float(t["mlkem768_encaps"]["median_s"]),
            mlkem_decaps_s=float(t["mlkem768_decaps"]["median_s"]),
            x25519_keygen_s=float(t["x25519_keygen"]["median_s"]),
            x25519_exchange_s=float(t["x25519_exchange"]["median_s"]),
            x25519_keygen_exchange_s=float(t["x25519_keygen_exchange"]["median_s"]),
            hkdf_s=float(t["hkdf_sha256"]["median_s"]),
            hmac_s=float(t["hmac_sha256"]["median_s"]),
            aes_ctr_1kb_s=float(t["aes128_ctr_1kb"]["median_s"]),
            mldsa_sign_s=float(t["mldsa65_sign"]["median_s"]),
            mldsa_verify_s=float(t["mldsa65_verify"]["median_s"]),
            msg_sizes=data["message_sizes_bytes"],
        )

    def composite_cost_s(self, op_name: str) -> float:
        """Return deterministic benchmarked operation cost in seconds."""
        comp = self.raw["composite_cpu_s"]
        if op_name in comp:
            return float(comp[op_name])
        raise KeyError(f"Unknown composite op: {op_name}")
