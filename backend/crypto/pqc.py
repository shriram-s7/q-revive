"""Post-quantum cryptography provider (ML-KEM-768 and ML-DSA-65).

Reads actual key, ciphertext, shared-secret, and signature sizes from the
underlying C-backed PQC library at runtime (never hardcodes PQC sizes).
Supports `liboqs-python` (`oqs`) when available with a native `liboqs` shared
library, and `pqcrypto` (PQClean FIPS 203 / FIPS 204 C extensions) otherwise.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Tuple

_BACKEND_PREF = os.environ.get("QREVIVE_PQC_BACKEND", "auto").lower()

_USE_OQS = False
if _BACKEND_PREF in ("auto", "oqs"):
    try:
        import oqs  # type: ignore

        with oqs.KeyEncapsulation("ML-KEM-768") as _kem_probe:
            _ = _kem_probe.details
        _USE_OQS = True
    except Exception:
        _USE_OQS = False

if not _USE_OQS:
    from pqcrypto import InvalidSignatureError as _PqCryptoInvalidSig  # type: ignore
    from pqcrypto.kem import ml_kem_768 as _pq_kem  # type: ignore
    from pqcrypto.sign import ml_dsa_65 as _pq_dsa  # type: ignore

    PQC_BACKEND = "pqcrypto (PQClean C)"
else:
    PQC_BACKEND = "liboqs-python"


@dataclass(frozen=True)
class PqcRuntimeInfo:
    """Runtime-queried parameters from the active PQC library."""

    backend: str
    kem_algorithm: str
    mlkem_ek_size: int
    mlkem_dk_size: int
    mlkem_ct_size: int
    mlkem_ss_size: int
    sig_algorithm: str
    mldsa_pk_size: int
    mldsa_sk_size: int
    mldsa_sig_size: int


def _probe_pqc_info() -> PqcRuntimeInfo:
    if _USE_OQS:
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            kd = kem.details
        with oqs.Signature("ML-DSA-65") as sig:
            sd = sig.details
        return PqcRuntimeInfo(
            backend=PQC_BACKEND,
            kem_algorithm=str(kd["name"]),
            mlkem_ek_size=int(kd["length_public_key"]),
            mlkem_dk_size=int(kd["length_secret_key"]),
            mlkem_ct_size=int(kd["length_ciphertext"]),
            mlkem_ss_size=int(kd["length_shared_secret"]),
            sig_algorithm=str(sd["name"]),
            mldsa_pk_size=int(sd["length_public_key"]),
            mldsa_sk_size=int(sd["length_secret_key"]),
            mldsa_sig_size=int(sd["length_signature"]),
        )

    return PqcRuntimeInfo(
        backend=PQC_BACKEND,
        kem_algorithm=str(_pq_kem.ALGORITHM),
        mlkem_ek_size=int(_pq_kem.PUBLIC_KEY_SIZE),
        mlkem_dk_size=int(_pq_kem.SECRET_KEY_SIZE),
        mlkem_ct_size=int(_pq_kem.CIPHERTEXT_SIZE),
        mlkem_ss_size=int(_pq_kem.SHARED_SECRET_SIZE),
        sig_algorithm=str(_pq_dsa.ALGORITHM),
        mldsa_pk_size=int(_pq_dsa.PUBLIC_KEY_SIZE),
        mldsa_sk_size=int(_pq_dsa.SECRET_KEY_SIZE),
        mldsa_sig_size=int(_pq_dsa.SIGNATURE_SIZE),
    )


_PQC_INFO = _probe_pqc_info()


def get_pqc_info() -> PqcRuntimeInfo:
    """Return runtime-measured PQC algorithm sizes and backend metadata."""
    return _PQC_INFO


def mlkem768_keygen() -> Tuple[bytes, bytes]:
    """Generate an ML-KEM-768 (encapsulation_key, decapsulation_key) pair."""
    if _USE_OQS:
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            ek = kem.generate_keypair()
            dk = kem.export_secret_key()
            return bytes(ek), bytes(dk)
    ek, dk = _pq_kem.keygen()
    return bytes(ek), bytes(dk)


def mlkem768_encaps(ek: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate against ML-KEM-768 public key; returns (ciphertext, shared_secret)."""
    if len(ek) != _PQC_INFO.mlkem_ek_size:
        raise ValueError(
            f"Invalid ML-KEM-768 encapsulation key length: {len(ek)} != {_PQC_INFO.mlkem_ek_size}"
        )
    if _USE_OQS:
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            ct, ss = kem.encap_secret(ek)
            return bytes(ct), bytes(ss)
    ct, ss = _pq_kem.encaps(ek)
    return bytes(ct), bytes(ss)


def mlkem768_decaps(dk: bytes, ct: bytes) -> bytes:
    """Decapsulate ML-KEM-768 ciphertext using decapsulation key; returns shared_secret."""
    if len(dk) != _PQC_INFO.mlkem_dk_size:
        raise ValueError(
            f"Invalid ML-KEM-768 secret key length: {len(dk)} != {_PQC_INFO.mlkem_dk_size}"
        )
    if len(ct) != _PQC_INFO.mlkem_ct_size:
        raise ValueError(
            f"Invalid ML-KEM-768 ciphertext length: {len(ct)} != {_PQC_INFO.mlkem_ct_size}"
        )
    if _USE_OQS:
        with oqs.KeyEncapsulation("ML-KEM-768", secret_key=dk) as kem:
            ss = kem.decap_secret(ct)
            return bytes(ss)
    ss = _pq_kem.decaps(dk, ct)
    return bytes(ss)


def mldsa65_keygen() -> Tuple[bytes, bytes]:
    """Generate an ML-DSA-65 (public_key, secret_key) signing keypair."""
    if _USE_OQS:
        with oqs.Signature("ML-DSA-65") as signer:
            pk = signer.generate_keypair()
            sk = signer.export_secret_key()
            return bytes(pk), bytes(sk)
    pk, sk = _pq_dsa.keygen()
    return bytes(pk), bytes(sk)


def mldsa65_sign(sk: bytes, message: bytes) -> bytes:
    """Sign message with ML-DSA-65 secret key."""
    if len(sk) != _PQC_INFO.mldsa_sk_size:
        raise ValueError(
            f"Invalid ML-DSA-65 secret key length: {len(sk)} != {_PQC_INFO.mldsa_sk_size}"
        )
    if _USE_OQS:
        with oqs.Signature("ML-DSA-65", secret_key=sk) as signer:
            return bytes(signer.sign(message))
    return bytes(_pq_dsa.sign(sk, message))


def mldsa65_verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """Verify ML-DSA-65 signature; returns True if valid, False otherwise."""
    if len(pk) != _PQC_INFO.mldsa_pk_size:
        return False
    if _USE_OQS:
        try:
            with oqs.Signature("ML-DSA-65") as verifier:
                return bool(verifier.verify(message, signature, pk))
        except Exception:
            return False
    try:
        _pq_dsa.verify(pk, message, signature)
        return True
    except _PqCryptoInvalidSig:
        return False
    except ValueError:
        return False
