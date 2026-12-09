"""Key derivation, hashing, and MAC primitives for Q-Revive.

Uses `cryptography` (OpenSSL-backed SHA-256, HKDF-SHA256, HMAC-SHA256).
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MASTER_KEY_LEN = 32
SESSION_KEY_LEN = 16
CONTROL_MAC_KEY_LEN = 32
RS_LEN = 32


@dataclass(frozen=True)
class DerivedFullKexKeys:
    """Session and resumption keys derived from a FULL_KEX transcript."""

    transcript_hash: bytes
    master: bytes
    session_key: bytes
    control_mac_key: bytes
    resumption_secret: bytes


def sha256(data: bytes) -> bytes:
    """Compute SHA-256 digest of `data`."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def hkdf_sha256(ikm: bytes, *, salt: bytes | None, info: bytes, length: int) -> bytes:
    """Derive `length` bytes using HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-SHA256 tag over `data` using `key`."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def verify_hmac_sha256(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time verify an HMAC-SHA256 tag."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    try:
        h.verify(tag)
        return True
    except InvalidSignature:
        return False


def derive_full_kex_keys(ikm: bytes, transcript: bytes) -> DerivedFullKexKeys:
    """Derive master, AES-128 session_key, control_mac_key, and RS per Section 4.1.

    - th = SHA256(transcript)
    - master = HKDF(ikm, salt=th, info="qrevive master")
    - session_key = 16 B, info="aes128 session"
    - control_mac_key = 32 B, info="control mac"
    - RS = 32 B, info="resumption"
    """
    th = sha256(transcript)
    master = hkdf_sha256(ikm, salt=th, info=b"qrevive master", length=MASTER_KEY_LEN)
    session_key = hkdf_sha256(
        master, salt=th, info=b"aes128 session", length=SESSION_KEY_LEN
    )
    control_mac_key = hkdf_sha256(
        master, salt=th, info=b"control mac", length=CONTROL_MAC_KEY_LEN
    )
    resumption_secret = hkdf_sha256(
        master, salt=th, info=b"resumption", length=RS_LEN
    )
    return DerivedFullKexKeys(
        transcript_hash=th,
        master=master,
        session_key=session_key,
        control_mac_key=control_mac_key,
        resumption_secret=resumption_secret,
    )


def derive_resume_session_key(
    rs: bytes,
    *,
    nonce_o: bytes,
    nonce_u: bytes,
    onu_id: str,
    epoch: int,
) -> bytes:
    """Derive 16-byte AES-128 session key during RESUME per Section 4.2.

    session_key = HKDF(RS, salt = nonce_O || nonce_U, info = "resume" || onu_id || epoch)
    """
    info = b"resume" + onu_id.encode("utf-8") + epoch.to_bytes(8, "big")
    return hkdf_sha256(
        rs,
        salt=nonce_o + nonce_u,
        info=info,
        length=SESSION_KEY_LEN,
    )


def derive_resume_control_mac_key(
    rs: bytes,
    *,
    nonce_o: bytes,
    nonce_u: bytes,
    onu_id: str,
    epoch: int,
) -> bytes:
    """Derive 32-byte control MAC key during RESUME (domain-separated from session key)."""
    info = b"resume control mac" + onu_id.encode("utf-8") + epoch.to_bytes(8, "big")
    return hkdf_sha256(
        rs,
        salt=nonce_o + nonce_u,
        info=info,
        length=CONTROL_MAC_KEY_LEN,
    )


def ratchet_rs(rs: bytes) -> bytes:
    """One-way ratchet of the Resumption Secret after each RESUME use (Section 4.2).

    RS <- HKDF(RS, info="ratchet")
    """
    return hkdf_sha256(rs, salt=None, info=b"ratchet", length=RS_LEN)
