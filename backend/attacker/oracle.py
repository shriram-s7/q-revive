"""Simulated 'future large-scale quantum computer' oracle (Section 7.2).

Clearly labelled as an educational simulation:
- Given power to break X25519 (reading ephemeral X25519 private keys from the
  sealed debug store) but NOT ML-KEM-768.
- Classical-only FULL_KEX sessions decrypt and reveal captured plaintext.
- Hybrid FULL_KEX and RESUME (rooted in hybrid RS) sessions remain LOCKED.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric import x25519

from backend.attacker.tap import PassiveFibreTap, SealedX25519DebugStore
from backend.crypto.aesctr import DataPlanePacket
from backend.crypto.fullkex import FullKexInit, FullKexMode, FullKexResp
from backend.crypto.kdf import derive_full_kex_keys


@dataclass(frozen=True)
class OracleSessionResult:
    onu_id: str
    epoch: int
    method: str  # "full_kex_classical" | "full_kex_hybrid" | "resume"
    status: str  # "DECRYPTED" | "LOCKED"
    reason: str
    recovered_plaintext: Optional[str] = None
    ciphertext_preview_hex: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "onu_id": self.onu_id,
            "epoch": self.epoch,
            "method": self.method,
            "status": self.status,
            "reason": self.reason,
            "recovered_plaintext": self.recovered_plaintext,
            "ciphertext_preview_hex": self.ciphertext_preview_hex,
        }


class FutureQuantumOracle:
    """Simulation of a future large-scale quantum computer running Shor's algorithm on X25519."""

    LABEL = "Simulation — future large-scale quantum computer (breaks X25519, not ML-KEM-768)"

    def __init__(
        self, tap: PassiveFibreTap, debug_store: SealedX25519DebugStore
    ) -> None:
        self.tap = tap
        self.debug_store = debug_store

    def analyze(self) -> list[OracleSessionResult]:
        """Attempt to decrypt all harvested sessions on the tapped fibre segment."""
        # Group captured FULL_KEX_INIT / FULL_KEX_RESP messages by onu_id
        inits_by_onu: dict[str, list[bytes]] = {}
        resps_by_onu: dict[str, list[bytes]] = {}
        for rec in self.tap.control_records:
            if rec.msg_type == "FULL_KEX_INIT":
                inits_by_onu.setdefault(rec.onu_id, []).append(rec.raw_bytes)
            elif rec.msg_type == "FULL_KEX_RESP":
                resps_by_onu.setdefault(rec.onu_id, []).append(rec.raw_bytes)

        # Group data packets by (onu_id, epoch, method)
        pkts_by_session: dict[tuple[str, int, str], list[DataPlanePacket]] = {}
        for pkt in self.tap.data_packets:
            pkts_by_session.setdefault((pkt.onu_id, pkt.epoch, pkt.method), []).append(pkt)

        results: list[OracleSessionResult] = []
        for (onu_id, epoch, method), pkts in sorted(pkts_by_session.items()):
            sample_pkt = pkts[-1]
            ct_hex = sample_pkt.ciphertext[:20].hex()

            if method == "resume":
                results.append(
                    OracleSessionResult(
                        onu_id=onu_id,
                        epoch=epoch,
                        method="resume",
                        status="LOCKED",
                        reason="Session key derived from hybrid-rooted RS (ML-KEM-768 secret unknown)",
                        recovered_plaintext=None,
                        ciphertext_preview_hex=ct_hex,
                    )
                )
                continue

            if method == "full_kex_hybrid":
                results.append(
                    OracleSessionResult(
                        onu_id=onu_id,
                        epoch=epoch,
                        method="full_kex_hybrid",
                        status="LOCKED",
                        reason="X25519 broken, but ML-KEM-768 shared secret remains quantum-resistant",
                        recovered_plaintext=None,
                        ciphertext_preview_hex=ct_hex,
                    )
                )
                continue

            # Classical FULL_KEX: attempt real reconstruction using broken X25519 key
            recovered_text = self._try_break_classical_session(
                onu_id=onu_id,
                pkt=sample_pkt,
                init_list=inits_by_onu.get(onu_id, []),
                resp_list=resps_by_onu.get(onu_id, []),
            )
            if recovered_text is not None:
                results.append(
                    OracleSessionResult(
                        onu_id=onu_id,
                        epoch=epoch,
                        method="full_kex_classical",
                        status="DECRYPTED",
                        reason="Quantum oracle broke X25519 ephemeral key and derived AES-128 session key",
                        recovered_plaintext=recovered_text,
                        ciphertext_preview_hex=ct_hex,
                    )
                )
            else:
                results.append(
                    OracleSessionResult(
                        onu_id=onu_id,
                        epoch=epoch,
                        method="full_kex_classical",
                        status="LOCKED",
                        reason="Classical handshake transcript not captured on tap",
                        recovered_plaintext=None,
                        ciphertext_preview_hex=ct_hex,
                    )
                )

        return results

    def _try_break_classical_session(
        self,
        *,
        onu_id: str,
        pkt: DataPlanePacket,
        init_list: list[bytes],
        resp_list: list[bytes],
    ) -> Optional[str]:
        if not init_list or not resp_list:
            return None

        # Candidate X25519 private keys from sealed store (OLT or ONU side)
        olt_sks = [
            sk for sk, m in self.debug_store.get_olt_keys(onu_id) if m == FullKexMode.CLASSICAL
        ]
        onu_sks = [
            sk for sk, m in self.debug_store.get_onu_keys(onu_id) if m == FullKexMode.CLASSICAL
        ]

        for init_raw in init_list:
            try:
                init_msg = FullKexInit.from_bytes(init_raw)
            except Exception:
                continue
            if init_msg.mode != FullKexMode.CLASSICAL:
                continue
            peer_u = x25519.X25519PublicKey.from_public_bytes(init_msg.x25519_pk_u)

            for resp_raw in resp_list:
                try:
                    resp_msg = FullKexResp.from_bytes(resp_raw)
                except Exception:
                    continue
                if resp_msg.mode != FullKexMode.CLASSICAL:
                    continue
                peer_o = x25519.X25519PublicKey.from_public_bytes(resp_msg.x25519_pk_o)
                transcript = init_raw + resp_raw

                # Try breaking OLT's X25519 private key
                for sk_bytes in olt_sks:
                    sk_obj = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
                    shared = sk_obj.exchange(peer_u)
                    derived = derive_full_kex_keys(shared, transcript)
                    pt = pkt.decrypt(derived.session_key)
                    if pt.startswith(b"XGS-PON DATA "):
                        return pt.decode("utf-8", errors="replace")

                # Or try breaking ONU's X25519 private key
                for sk_bytes in onu_sks:
                    sk_obj = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
                    shared = sk_obj.exchange(peer_o)
                    derived = derive_full_kex_keys(shared, transcript)
                    pt = pkt.decrypt(derived.session_key)
                    if pt.startswith(b"XGS-PON DATA "):
                        return pt.decode("utf-8", errors="replace")
        return None
