"""AES-128-CTR data-plane encryption and decryption (XGS-PON model)."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES128_KEY_LEN = 16
CTR_NONCE_LEN = 16


def aes128_ctr_encrypt(key: bytes, plaintext: bytes, *, nonce: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt `plaintext` with AES-128-CTR. Returns (nonce, ciphertext)."""
    if len(key) != AES128_KEY_LEN:
        raise ValueError(f"AES-128 key must be {AES128_KEY_LEN} bytes, got {len(key)}")
    if nonce is None:
        nonce = os.urandom(CTR_NONCE_LEN)
    elif len(nonce) != CTR_NONCE_LEN:
        raise ValueError(f"AES-CTR nonce must be {CTR_NONCE_LEN} bytes, got {len(nonce)}")

    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return nonce, ciphertext


def aes128_ctr_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt `ciphertext` with AES-128-CTR."""
    if len(key) != AES128_KEY_LEN:
        raise ValueError(f"AES-128 key must be {AES128_KEY_LEN} bytes, got {len(key)}")
    if len(nonce) != CTR_NONCE_LEN:
        raise ValueError(f"AES-CTR nonce must be {CTR_NONCE_LEN} bytes, got {len(nonce)}")

    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def make_frame_nonce(epoch: int, seq: int) -> bytes:
    """Deterministic 16-byte AES-CTR nonce from (epoch, frame_seq) so (key, nonce) never repeats."""
    return struct.pack("!QQ", epoch & 0xFFFFFFFFFFFFFFFF, seq & 0xFFFFFFFFFFFFFFFF)


@dataclass(frozen=True)
class DataPlanePacket:
    """Encrypted data-plane sample frame sent between ONU and OLT."""

    onu_id: str
    epoch: int
    seq: int
    nonce: bytes
    ciphertext: bytes
    method: str = "unknown"  # "full_kex_classical", "full_kex_hybrid", "resume"

    @classmethod
    def encrypt(
        cls,
        *,
        onu_id: str,
        key: bytes,
        epoch: int,
        seq: int,
        plaintext: bytes,
        method: str = "unknown",
    ) -> DataPlanePacket:
        nonce = make_frame_nonce(epoch, seq)
        _, ct = aes128_ctr_encrypt(key, plaintext, nonce=nonce)
        return cls(
            onu_id=onu_id,
            epoch=epoch,
            seq=seq,
            nonce=nonce,
            ciphertext=ct,
            method=method,
        )

    def decrypt(self, key: bytes) -> bytes:
        return aes128_ctr_decrypt(key, self.nonce, self.ciphertext)
