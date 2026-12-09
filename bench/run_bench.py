"""Benchmark real cryptographic operations (median of N=1000 runs) and
measure serialized protocol message sizes into `bench/params.json`.

Usage:
    python -m bench.run_bench [--runs 1000] [--output bench/params.json]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from backend.crypto import (
    AuthMode,
    FullKexMode,
    OltFullKexHandshake,
    OltResumeSession,
    OnuFullKexHandshake,
    OnuResumeState,
    aes128_ctr_encrypt,
    create_psk_credential,
    get_pqc_info,
    hkdf_sha256,
    hmac_sha256,
)
from backend.crypto.pqc import (
    mldsa65_keygen,
    mldsa65_sign,
    mldsa65_verify,
    mlkem768_decaps,
    mlkem768_encaps,
    mlkem768_keygen,
)

DEFAULT_PARAMS_PATH = Path(__file__).resolve().parent / "params.json"


def _bench_op(fn: Callable[[], Any], runs: int) -> dict[str, float]:
    # Warm-up
    for _ in range(min(10, runs)):
        fn()
    samples_ns: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_ns.append(t1 - t0)
    samples_ns.sort()
    median_ns = statistics.median(samples_ns)
    mean_ns = statistics.fmean(samples_ns)
    p95_idx = min(len(samples_ns) - 1, int(0.95 * len(samples_ns)))
    return {
        "runs": runs,
        "median_us": round(median_ns / 1_000.0, 3),
        "mean_us": round(mean_ns / 1_000.0, 3),
        "p95_us": round(samples_ns[p95_idx] / 1_000.0, 3),
        "median_s": median_ns / 1_000_000_000.0,
    }


def _measure_message_sizes() -> dict[str, Any]:
    sample_id = "onu-0001"
    psk = create_psk_credential(sample_id)

    def _measure_fullkex(mode: FullKexMode, auth_mode: AuthMode) -> dict[str, int]:
        if auth_mode == AuthMode.MLDSA65:
            olt_pk, olt_sk = mldsa65_keygen()
            onu_pk, onu_sk = mldsa65_keygen()
        else:
            olt_pk = olt_sk = onu_pk = onu_sk = None
        onu = OnuFullKexHandshake(
            sample_id,
            mode=mode,
            auth_mode=auth_mode,
            psk=psk,
            onu_mldsa_sk=onu_sk,
            olt_mldsa_pk=olt_pk,
        )
        olt = OltFullKexHandshake(
            psk=psk,
            olt_mldsa_sk=olt_sk,
            onu_mldsa_pk=onu_pk,
        )
        init_b = onu.create_init().to_bytes()
        resp_msg = olt.process_init(
            type(onu._init_msg).from_bytes(init_b) if onu._init_msg else None  # type: ignore[arg-type]
        )
        resp_b = resp_msg.to_bytes()
        fin_msg, _ = onu.process_resp(type(resp_msg).from_bytes(resp_b))
        fin_b = fin_msg.to_bytes()
        return {
            "init_bytes": len(init_b),
            "resp_bytes": len(resp_b),
            "fin_bytes": len(fin_b),
            "total_bytes": len(init_b) + len(resp_b) + len(fin_b),
        }

    # Measure RESUME from serialized wire messages
    onu_r = OnuResumeState(sample_id, resumption_secret=b"\xab" * 32, epoch=0, rs_expiry=1e9)
    olt_r = OltResumeSession(sample_id, resumption_secret=b"\xab" * 32, epoch=0, rs_expiry=1e9)
    req_b = olt_r.create_req(now=1.0).to_bytes()
    resp_b = onu_r.handle_req(
        __import__("backend.crypto.resume", fromlist=["ResumeReq"]).ResumeReq.from_bytes(req_b),
        now=1.0,
    ).to_bytes()
    ack_msg, _ = olt_r.handle_resp(
        __import__("backend.crypto.resume", fromlist=["ResumeResp"]).ResumeResp.from_bytes(resp_b),
        now=1.0,
    )
    ack_b = ack_msg.to_bytes()

    return {
        "full_kex_classical_psk": _measure_fullkex(FullKexMode.CLASSICAL, AuthMode.PSK),
        "full_kex_hybrid_psk": _measure_fullkex(FullKexMode.HYBRID, AuthMode.PSK),
        "full_kex_hybrid_mldsa65": _measure_fullkex(FullKexMode.HYBRID, AuthMode.MLDSA65),
        "resume": {
            "req_bytes": len(req_b),
            "resp_bytes": len(resp_b),
            "ack_bytes": len(ack_b),
            "total_bytes": len(req_b) + len(resp_b) + len(ack_b),
        },
    }


def run_benchmark(runs: int = 1000, output_path: Path = DEFAULT_PARAMS_PATH) -> dict[str, Any]:
    """Run all cryptographic microbenchmarks and write `params.json`."""
    pqc_info = get_pqc_info()

    # Pre-generate fixtures so each microbenchmark measures only its target primitive
    ek, dk = mlkem768_keygen()
    ct, _ = mlkem768_encaps(ek)

    sk_a = x25519.X25519PrivateKey.generate()
    pk_b = x25519.X25519PrivateKey.generate().public_key()
    pk_b_bytes = pk_b.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    ikm = b"\x01" * 64
    salt = b"\x02" * 32
    hmac_key = b"\x03" * 32
    hmac_msg = b"\x04" * 128
    aes_key = b"\x05" * 16
    aes_nonce = b"\x06" * 16
    aes_payload = b"\x07" * 1024

    dsa_pk, dsa_sk = mldsa65_keygen()
    dsa_msg = b"qrevive-mldsa-benchmark-transcript" * 4
    dsa_sig = mldsa65_sign(dsa_sk, dsa_msg)

    def _x25519_keygen_and_exchange() -> bytes:
        k = x25519.X25519PrivateKey.generate()
        peer = x25519.X25519PublicKey.from_public_bytes(pk_b_bytes)
        return k.exchange(peer)

    timings = {
        "mlkem768_keygen": _bench_op(mlkem768_keygen, runs),
        "mlkem768_encaps": _bench_op(lambda: mlkem768_encaps(ek), runs),
        "mlkem768_decaps": _bench_op(lambda: mlkem768_decaps(dk, ct), runs),
        "x25519_keygen": _bench_op(x25519.X25519PrivateKey.generate, runs),
        "x25519_exchange": _bench_op(lambda: sk_a.exchange(pk_b), runs),
        "x25519_keygen_exchange": _bench_op(_x25519_keygen_and_exchange, runs),
        "hkdf_sha256": _bench_op(
            lambda: hkdf_sha256(ikm, salt=salt, info=b"qrevive master", length=32),
            runs,
        ),
        "hmac_sha256": _bench_op(lambda: hmac_sha256(hmac_key, hmac_msg), runs),
        "aes128_ctr_1kb": _bench_op(
            lambda: aes128_ctr_encrypt(aes_key, aes_payload, nonce=aes_nonce),
            runs,
        ),
        "mldsa65_sign": _bench_op(lambda: mldsa65_sign(dsa_sk, dsa_msg), runs),
        "mldsa65_verify": _bench_op(lambda: mldsa65_verify(dsa_pk, dsa_msg, dsa_sig), runs),
    }

    # Composite per-handshake CPU budgets (derived from measured primitive medians)
    t = timings
    composite_cpu_s = {
        "full_kex_classical_onu_s": (
            t["x25519_keygen_exchange"]["median_s"]
            + 4.0 * t["hkdf_sha256"]["median_s"]
            + 2.0 * t["hmac_sha256"]["median_s"]
        ),
        "full_kex_classical_olt_s": (
            t["x25519_keygen_exchange"]["median_s"]
            + 4.0 * t["hkdf_sha256"]["median_s"]
            + 2.0 * t["hmac_sha256"]["median_s"]
        ),
        "full_kex_hybrid_onu_s": (
            t["mlkem768_keygen"]["median_s"]
            + t["mlkem768_decaps"]["median_s"]
            + t["x25519_keygen_exchange"]["median_s"]
            + 4.0 * t["hkdf_sha256"]["median_s"]
            + 2.0 * t["hmac_sha256"]["median_s"]
        ),
        "full_kex_hybrid_olt_s": (
            t["mlkem768_encaps"]["median_s"]
            + t["x25519_keygen_exchange"]["median_s"]
            + 4.0 * t["hkdf_sha256"]["median_s"]
            + 2.0 * t["hmac_sha256"]["median_s"]
        ),
        "resume_onu_s": (
            3.0 * t["hkdf_sha256"]["median_s"] + 2.0 * t["hmac_sha256"]["median_s"]
        ),
        "resume_olt_s": (
            3.0 * t["hkdf_sha256"]["median_s"] + 2.0 * t["hmac_sha256"]["median_s"]
        ),
    }

    params: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "runs_per_op": runs,
        "machine": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "python_version": sys.version.split()[0],
        },
        "pqc_library": {
            "backend": pqc_info.backend,
            "kem_algorithm": pqc_info.kem_algorithm,
            "mlkem_ek_bytes": pqc_info.mlkem_ek_size,
            "mlkem_dk_bytes": pqc_info.mlkem_dk_size,
            "mlkem_ct_bytes": pqc_info.mlkem_ct_size,
            "mlkem_ss_bytes": pqc_info.mlkem_ss_size,
            "sig_algorithm": pqc_info.sig_algorithm,
            "mldsa_pk_bytes": pqc_info.mldsa_pk_size,
            "mldsa_sk_bytes": pqc_info.mldsa_sk_size,
            "mldsa_sig_bytes": pqc_info.mldsa_sig_size,
        },
        "timings": timings,
        "composite_cpu_s": composite_cpu_s,
        "message_sizes_bytes": _measure_message_sizes(),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(params, indent=2), encoding="utf-8")
    return params


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Q-Revive crypto benchmark.")
    parser.add_argument("--runs", type=int, default=1000, help="Iterations per operation (default: 1000)")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_PARAMS_PATH,
        help="Output JSON path (default: bench/params.json)",
    )
    args = parser.parse_args()
    params = run_benchmark(runs=args.runs, output_path=args.output)
    print(f"Wrote benchmark results ({params['runs_per_op']} runs) to {args.output}")
    for name, stats in params["timings"].items():
        print(f"  {name:24s} median={stats['median_us']:9.2f} us  p95={stats['p95_us']:9.2f} us")
    print("Message sizes (measured from serialized bytes):")
    for k, v in params["message_sizes_bytes"].items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
