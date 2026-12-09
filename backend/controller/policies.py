"""Controller policies, priority tiers, and model assumptions registry."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum
from typing import Any


class Tier(IntEnum):
    """Priority tiers stored in the controller."""

    TIER1 = 1  # Hospital / Emergency / Police
    TIER2 = 2  # Business / Critical Infrastructure
    TIER3 = 3  # Residential


@dataclass
class PolicyConfig:
    """Altiplano-like controller policy & network emulation parameters."""

    # Topology & Tiers
    onus_per_port: int = 64
    tier1_pct: float = 0.01
    tier2_pct: float = 0.09
    tier3_pct: float = 0.90

    # Control-plane framing & bandwidth (per-port and OLT aggregate)
    frame_payload_bytes: int = 48  # Assumption — verify against ITU-T G.9807.1 PLOAM/OMCI
    port_bytes_per_sec: float = 12_000.0
    port_frames_per_sec: float = 250.0
    olt_bytes_per_sec_per_port: float = 10_000.0
    olt_frames_per_sec_per_port: float = 200.0
    olt_max_queue_frames_per_port: int = 128

    # Q-Revive tier reserved capacity shares (sum <= 1.0)
    tier1_reserved_share: float = 0.35
    tier2_reserved_share: float = 0.25
    tier3_share: float = 0.40

    # Optical channel latency & loss
    base_rtt_s: float = 0.002
    loss_prob: float = 0.01

    # CPU model
    olt_cpu_cores: int = 4
    olt_cpu_factor: float = 1.0
    onu_cpu_factor: float = 5.0

    # Timeouts & backoff
    naive_timeout_s: float = 2.0
    qrevive_base_timeout_s: float = 1.5
    qrevive_max_backoff_s: float = 8.0
    qrevive_resume_timeout_s: float = 1.5
    qrevive_jitter: float = 0.40

    # Key lifetime & deferred PQC refresh
    rs_lifetime_s: float = 86_400.0  # 24 hours simulated
    refresh_window_s: float = 7_200.0  # 2 hours simulated
    deferred_refresh_budget_share: float = 0.25  # Only use leftover/low-priority budget

    # Scale threshold for Fast Mode vs Real-Crypto Mode
    fast_mode_threshold: int = 10_000
    fast_mode_sample_size: int = 500

    # Key activation offset (future frames)
    activation_frame_lead: int = 4

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyConfig:
        valid = {k: v for k, v in data.items() if hasattr(cls, k)}
        return cls(**valid)

    def effective_olt_bytes_per_sec(self, num_ports: int) -> float:
        return max(16, num_ports) * self.olt_bytes_per_sec_per_port

    def effective_olt_frames_per_sec(self, num_ports: int) -> float:
        return max(16, num_ports) * self.olt_frames_per_sec_per_port


def get_model_assumptions(
    policy: PolicyConfig, bench_params: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Return structured list of all parameters with source: benchmark | standard | assumption."""
    items: list[dict[str, Any]] = [
        {
            "name": "PON Split Ratio",
            "key": "onus_per_port",
            "value": f"1:{policy.onus_per_port}",
            "source": "standard",
            "note": "Typical XGS-PON optical split (ITU-T G.9807.1 family)",
        },
        {
            "name": "ML-KEM-768 Key / Ciphertext Sizes",
            "key": "mlkem768_sizes",
            "value": "ek=1184 B, ct=1088 B, ss=32 B",
            "source": "standard",
            "note": "NIST FIPS 203, verified at runtime from PQC library",
        },
        {
            "name": "X25519 Key Size",
            "key": "x25519_pk_bytes",
            "value": "32 B",
            "source": "standard",
            "note": "RFC 7748 Montgomery curve public key",
        },
        {
            "name": "Data-Plane Cipher",
            "key": "data_cipher",
            "value": "AES-128-CTR",
            "source": "standard",
            "note": "Matches XGS-PON AES-128 counter-mode framing",
        },
        {
            "name": "Control Frame Payload Size",
            "key": "frame_payload_bytes",
            "value": f"{policy.frame_payload_bytes} B",
            "source": "assumption",
            "note": "Verify against ITU-T G.9807.1 PLOAM/OMCI framing",
        },
        {
            "name": "Per-Port Control Channel Rate",
            "key": "port_bytes_per_sec",
            "value": f"{policy.port_bytes_per_sec:,.0f} B/s ({policy.port_frames_per_sec:.0f} frames/s)",
            "source": "assumption",
            "note": "Emulated PLOAM/OMCI management channel budget per PON port",
        },
        {
            "name": "OLT Aggregate Control Budget (per port)",
            "key": "olt_bytes_per_sec_per_port",
            "value": f"{policy.olt_bytes_per_sec_per_port:,.0f} B/s ({policy.olt_frames_per_sec_per_port:.0f} frames/s)",
            "source": "assumption",
            "note": "Shared OLT management plane rate across active line cards",
        },
        {
            "name": "Base Optical RTT",
            "key": "base_rtt_s",
            "value": f"{policy.base_rtt_s * 1000:.1f} ms",
            "source": "assumption",
            "note": "20 km fibre propagation + MAC framing delay",
        },
        {
            "name": "Control Frame Loss Probability",
            "key": "loss_prob",
            "value": f"{policy.loss_prob * 100:.1f}%",
            "source": "assumption",
            "note": "Transient post-outage bit/burst error probability",
        },
        {
            "name": "OLT Crypto Workers & CPU Factor",
            "key": "olt_cpu",
            "value": f"{policy.olt_cpu_cores} cores × {policy.olt_cpu_factor:.1f}×",
            "source": "assumption",
            "note": "Multiplies benchmarked median CPU time on OLT",
        },
        {
            "name": "ONU CPU Slowdown Factor",
            "key": "onu_cpu_factor",
            "value": f"{policy.onu_cpu_factor:.1f}×",
            "source": "assumption",
            "note": "Embedded modem CPU modelled slower than laptop benchmark",
        },
        {
            "name": "Tier Distribution (T1 / T2 / T3)",
            "key": "tier_mix",
            "value": f"{policy.tier1_pct*100:.0f}% / {policy.tier2_pct*100:.0f}% / {policy.tier3_pct*100:.0f}%",
            "source": "assumption",
            "note": "Emergency/Hospital, Business, Residential mix",
        },
        {
            "name": "RS Lifetime & Deferred PQC Refresh Window",
            "key": "rs_refresh",
            "value": f"RS={policy.rs_lifetime_s/3600:.0f} h, Refresh={policy.refresh_window_s/3600:.0f} h",
            "source": "assumption",
            "note": "Resumption secret expiry and post-recovery FULL_KEX window",
        },
        {
            "name": "Authentication Credential",
            "key": "auth_simplification",
            "value": "Per-device PSK (optional ML-DSA-65)",
            "source": "assumption",
            "note": "Prototype simplification; production requires vendor/X.509 provisioning",
        },
    ]

    if bench_params:
        timings = bench_params.get("timings", {})
        sizes = bench_params.get("message_sizes_bytes", {})
        if "mlkem768_keygen" in timings:
            items.append(
                {
                    "name": "ML-KEM-768 Keygen / Encaps / Decaps",
                    "key": "mlkem768_bench",
                    "value": (
                        f"{timings['mlkem768_keygen']['median_us']:.1f} / "
                        f"{timings['mlkem768_encaps']['median_us']:.1f} / "
                        f"{timings['mlkem768_decaps']['median_us']:.1f} µs"
                    ),
                    "source": "benchmark",
                    "note": f"Median of {bench_params.get('runs_per_op', 1000)} real runs",
                }
            )
        if "x25519_keygen_exchange" in timings:
            items.append(
                {
                    "name": "X25519 Keygen+Exchange / HKDF / HMAC",
                    "key": "classical_bench",
                    "value": (
                        f"{timings['x25519_keygen_exchange']['median_us']:.1f} / "
                        f"{timings['hkdf_sha256']['median_us']:.1f} / "
                        f"{timings['hmac_sha256']['median_us']:.1f} µs"
                    ),
                    "source": "benchmark",
                    "note": f"Median of {bench_params.get('runs_per_op', 1000)} real runs",
                }
            )
        if sizes:
            hyb = sizes.get("full_kex_hybrid_psk", {}).get("total_bytes")
            cls = sizes.get("full_kex_classical_psk", {}).get("total_bytes")
            res = sizes.get("resume", {}).get("total_bytes")
            items.append(
                {
                    "name": "Measured Protocol Wire Sizes",
                    "key": "wire_sizes",
                    "value": f"Hybrid={hyb} B, Classical={cls} B, RESUME={res} B",
                    "source": "benchmark",
                    "note": "Measured directly from serialized binary frames",
                }
            )
    return items
