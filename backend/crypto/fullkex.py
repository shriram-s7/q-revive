"""FULL_KEX protocol implementation (Hybrid X25519+ML-KEM-768 and Classical X25519).

Implements Section 4.1:
  1. ONU -> OLT  FULL_KEX_INIT { onu_id, x25519_pk_U (32 B), [mlkem_ek_U], nonce_U (16 B) }
  2. OLT -> ONU  FULL_KEX_RESP { x25519_pk_O (32 B), [mlkem_ct], nonce_O (16 B), mac_O }
  3. ONU -> OLT  FULL_KEX_FIN  { mac_U }

Authentication:
  - Default (`AuthMode.PSK`): per-device pre-provisioned registration key used in
    HMAC-SHA256 `mac_O` / `mac_U` over the handshake transcript.
    NOTE (prototype simplification): production PON standards would use X.509/OMCI
    device certificates or vendor-provisioned asymmetric root identities.
  - Optional (`AuthMode.MLDSA65`): ML-DSA-65 device & OLT signatures over transcript.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from backend.crypto.kdf import (
    derive_full_kex_keys,
    hmac_sha256,
    sha256,
    verify_hmac_sha256,
)
from backend.crypto.pqc import (
    get_pqc_info,
    mldsa65_sign,
    mldsa65_verify,
    mlkem768_decaps,
    mlkem768_encaps,
    mlkem768_keygen,
)

NONCE_LEN = 16
X25519_PK_LEN = 32
DEFAULT_RS_LIFETIME_S = 24.0 * 3600.0  # 24 hours simulated

_MSG_FULL_KEX_INIT = 0x01
_MSG_FULL_KEX_RESP = 0x02
_MSG_FULL_KEX_FIN = 0x03


class FullKexMode(str, Enum):
    HYBRID = "hybrid"
    CLASSICAL = "classical"


class AuthMode(str, Enum):
    """Prototype authentication mode for FULL_KEX."""

    PSK = "psk"  # Prototype simplification: per-device pre-provisioned registration key
    MLDSA65 = "mldsa65"  # Optional ML-DSA-65 post-quantum signatures


class FullKexError(Exception):
    """Base error for FULL_KEX protocol failures."""


class FullKexAuthError(FullKexError):
    """Raised when mac_O / mac_U or ML-DSA-65 signature verification fails."""


class FullKexProtocolError(FullKexError):
    """Raised on malformed message or invalid protocol state."""


def create_psk_credential(onu_id: str, master_seed: bytes = b"qrevive-dev-psk") -> bytes:
    """Derive a deterministic per-device pre-provisioned registration key (prototype simplification)."""
    return sha256(master_seed + b":" + onu_id.encode("utf-8"))


def _pack_bytes(data: bytes) -> bytes:
    return struct.pack("!H", len(data)) + data


def _unpack_bytes(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 2 > len(buf):
        raise FullKexProtocolError("Truncated length field")
    (length,) = struct.unpack("!H", buf[offset : offset + 2])
    offset += 2
    if offset + length > len(buf):
        raise FullKexProtocolError("Truncated payload field")
    return buf[offset : offset + length], offset + length


@dataclass(frozen=True)
class FullKexInit:
    onu_id: str
    mode: FullKexMode
    auth_mode: AuthMode
    x25519_pk_u: bytes
    mlkem_ek_u: bytes  # Empty in CLASSICAL mode
    nonce_u: bytes

    def to_bytes(self) -> bytes:
        """Serialize wire message; actual byte length is measured from output."""
        mode_flag = 1 if self.mode == FullKexMode.HYBRID else 0
        auth_flag = 1 if self.auth_mode == AuthMode.MLDSA65 else 0
        flags = (auth_flag << 1) | mode_flag
        onu_b = self.onu_id.encode("utf-8")
        parts = [
            struct.pack("!BB", _MSG_FULL_KEX_INIT, flags),
            _pack_bytes(onu_b),
            self.x25519_pk_u,
            self.nonce_u,
        ]
        if self.mode == FullKexMode.HYBRID:
            parts.append(self.mlkem_ek_u)
        return b"".join(parts)

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> FullKexInit:
        if len(raw) < 2 + 2 + X25519_PK_LEN + NONCE_LEN:
            raise FullKexProtocolError("FULL_KEX_INIT too short")
        msg_type, flags = struct.unpack("!BB", raw[:2])
        if msg_type != _MSG_FULL_KEX_INIT:
            raise FullKexProtocolError(f"Unexpected message type: {msg_type:#x}")
        mode = FullKexMode.HYBRID if (flags & 0x01) else FullKexMode.CLASSICAL
        auth_mode = AuthMode.MLDSA65 if (flags & 0x02) else AuthMode.PSK
        offset = 2
        onu_b, offset = _unpack_bytes(raw, offset)
        onu_id = onu_b.decode("utf-8")
        if offset + X25519_PK_LEN + NONCE_LEN > len(raw):
            raise FullKexProtocolError("FULL_KEX_INIT missing x25519_pk_U or nonce_U")
        x25519_pk_u = raw[offset : offset + X25519_PK_LEN]
        offset += X25519_PK_LEN
        nonce_u = raw[offset : offset + NONCE_LEN]
        offset += NONCE_LEN
        if mode == FullKexMode.HYBRID:
            ek_len = get_pqc_info().mlkem_ek_size
            if offset + ek_len != len(raw):
                raise FullKexProtocolError(
                    f"FULL_KEX_INIT invalid ML-KEM-768 ek length: {len(raw) - offset} != {ek_len}"
                )
            mlkem_ek_u = raw[offset:]
        else:
            if offset != len(raw):
                raise FullKexProtocolError("Unexpected trailing bytes in classical FULL_KEX_INIT")
            mlkem_ek_u = b""
        return cls(
            onu_id=onu_id,
            mode=mode,
            auth_mode=auth_mode,
            x25519_pk_u=x25519_pk_u,
            mlkem_ek_u=mlkem_ek_u,
            nonce_u=nonce_u,
        )


@dataclass(frozen=True)
class FullKexResp:
    mode: FullKexMode
    auth_mode: AuthMode
    x25519_pk_o: bytes
    mlkem_ct: bytes  # Empty in CLASSICAL mode
    nonce_o: bytes
    mac_o: bytes  # HMAC tag (PSK) or ML-DSA-65 signature (MLDSA65)

    def body_bytes(self) -> bytes:
        """Canonical body bytes before mac_O (used in transcript authentication)."""
        mode_flag = 1 if self.mode == FullKexMode.HYBRID else 0
        auth_flag = 1 if self.auth_mode == AuthMode.MLDSA65 else 0
        flags = (auth_flag << 1) | mode_flag
        parts = [
            struct.pack("!BB", _MSG_FULL_KEX_RESP, flags),
            self.x25519_pk_o,
            self.nonce_o,
        ]
        if self.mode == FullKexMode.HYBRID:
            parts.append(self.mlkem_ct)
        return b"".join(parts)

    def to_bytes(self) -> bytes:
        return self.body_bytes() + _pack_bytes(self.mac_o)

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> FullKexResp:
        if len(raw) < 2 + X25519_PK_LEN + NONCE_LEN + 2:
            raise FullKexProtocolError("FULL_KEX_RESP too short")
        msg_type, flags = struct.unpack("!BB", raw[:2])
        if msg_type != _MSG_FULL_KEX_RESP:
            raise FullKexProtocolError(f"Unexpected message type: {msg_type:#x}")
        mode = FullKexMode.HYBRID if (flags & 0x01) else FullKexMode.CLASSICAL
        auth_mode = AuthMode.MLDSA65 if (flags & 0x02) else AuthMode.PSK
        offset = 2
        x25519_pk_o = raw[offset : offset + X25519_PK_LEN]
        offset += X25519_PK_LEN
        nonce_o = raw[offset : offset + NONCE_LEN]
        offset += NONCE_LEN
        if mode == FullKexMode.HYBRID:
            ct_len = get_pqc_info().mlkem_ct_size
            if offset + ct_len + 2 > len(raw):
                raise FullKexProtocolError("FULL_KEX_RESP missing ML-KEM-768 ct")
            mlkem_ct = raw[offset : offset + ct_len]
            offset += ct_len
        else:
            mlkem_ct = b""
        mac_o, offset = _unpack_bytes(raw, offset)
        if offset != len(raw):
            raise FullKexProtocolError("Unexpected trailing bytes in FULL_KEX_RESP")
        return cls(
            mode=mode,
            auth_mode=auth_mode,
            x25519_pk_o=x25519_pk_o,
            mlkem_ct=mlkem_ct,
            nonce_o=nonce_o,
            mac_o=mac_o,
        )


@dataclass(frozen=True)
class FullKexFin:
    mac_u: bytes  # HMAC tag (PSK) or ML-DSA-65 signature (MLDSA65)

    def to_bytes(self) -> bytes:
        return struct.pack("!B", _MSG_FULL_KEX_FIN) + _pack_bytes(self.mac_u)

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> FullKexFin:
        if len(raw) < 3:
            raise FullKexProtocolError("FULL_KEX_FIN too short")
        if raw[0] != _MSG_FULL_KEX_FIN:
            raise FullKexProtocolError(f"Unexpected message type: {raw[0]:#x}")
        mac_u, offset = _unpack_bytes(raw, 1)
        if offset != len(raw):
            raise FullKexProtocolError("Unexpected trailing bytes in FULL_KEX_FIN")
        return cls(mac_u=mac_u)


@dataclass(frozen=True)
class FullKexSessionKeys:
    """Outputs established after FULL_KEX completes."""

    onu_id: str
    mode: FullKexMode
    auth_mode: AuthMode
    session_key: bytes
    control_mac_key: bytes
    resumption_secret: bytes
    transcript_hash: bytes
    epoch: int
    rs_expiry: float
    # Sealed debug copy of ephemeral X25519 secret bytes (used ONLY by simulated quantum oracle)
    debug_x25519_sk_bytes: Optional[bytes] = None


def _x25519_pk_bytes(sk: x25519.X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _x25519_sk_bytes(sk: x25519.X25519PrivateKey) -> bytes:
    return sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _x25519_exchange(sk: x25519.X25519PrivateKey, peer_pk_bytes: bytes) -> bytes:
    try:
        peer_pk = x25519.X25519PublicKey.from_public_bytes(peer_pk_bytes)
        return sk.exchange(peer_pk)
    except Exception as exc:
        raise FullKexProtocolError(f"Invalid X25519 peer public key: {exc}") from exc


def _sign_auth(
    auth_mode: AuthMode,
    data: bytes,
    *,
    psk: Optional[bytes],
    mldsa_sk: Optional[bytes],
) -> bytes:
    if auth_mode == AuthMode.PSK:
        if psk is None:
            raise FullKexProtocolError("PSK credential required for AuthMode.PSK")
        return hmac_sha256(psk, data)
    if mldsa_sk is None:
        raise FullKexProtocolError("ML-DSA-65 secret key required for AuthMode.MLDSA65")
    return mldsa65_sign(mldsa_sk, data)


def _verify_auth(
    auth_mode: AuthMode,
    data: bytes,
    tag_or_sig: bytes,
    *,
    psk: Optional[bytes],
    mldsa_pk: Optional[bytes],
) -> bool:
    if auth_mode == AuthMode.PSK:
        if psk is None:
            return False
        return verify_hmac_sha256(psk, data, tag_or_sig)
    if mldsa_pk is None:
        return False
    return mldsa65_verify(mldsa_pk, data, tag_or_sig)


class OnuFullKexHandshake:
    """ONU-side state machine for a single FULL_KEX handshake."""

    def __init__(
        self,
        onu_id: str,
        *,
        mode: FullKexMode = FullKexMode.HYBRID,
        auth_mode: AuthMode = AuthMode.PSK,
        psk: Optional[bytes] = None,
        onu_mldsa_sk: Optional[bytes] = None,
        olt_mldsa_pk: Optional[bytes] = None,
        rs_lifetime: float = DEFAULT_RS_LIFETIME_S,
        capture_debug_x25519: bool = False,
    ) -> None:
        self.onu_id = onu_id
        self.mode = mode
        self.auth_mode = auth_mode
        self._psk = psk
        self._onu_mldsa_sk = onu_mldsa_sk
        self._olt_mldsa_pk = olt_mldsa_pk
        self.rs_lifetime = rs_lifetime
        self.capture_debug_x25519 = capture_debug_x25519

        self._x25519_sk: Optional[x25519.X25519PrivateKey] = None
        self._mlkem_dk: Optional[bytes] = None
        self._init_msg: Optional[FullKexInit] = None

    def create_init(self) -> FullKexInit:
        """Step 1 (ONU -> OLT): generate ephemeral keys and emit FULL_KEX_INIT."""
        self._x25519_sk = x25519.X25519PrivateKey.generate()
        x25519_pk_u = _x25519_pk_bytes(self._x25519_sk)
        if self.mode == FullKexMode.HYBRID:
            mlkem_ek_u, self._mlkem_dk = mlkem768_keygen()
        else:
            mlkem_ek_u = b""
            self._mlkem_dk = None
        nonce_u = os.urandom(NONCE_LEN)
        self._init_msg = FullKexInit(
            onu_id=self.onu_id,
            mode=self.mode,
            auth_mode=self.auth_mode,
            x25519_pk_u=x25519_pk_u,
            mlkem_ek_u=mlkem_ek_u,
            nonce_u=nonce_u,
        )
        return self._init_msg

    def process_resp(
        self, resp: FullKexResp, *, now: float = 0.0
    ) -> tuple[FullKexFin, FullKexSessionKeys]:
        """Step 2-3 (ONU): verify mac_O, derive keys, and emit FULL_KEX_FIN."""
        if self._init_msg is None or self._x25519_sk is None:
            raise FullKexProtocolError("create_init() must be called before process_resp()")
        if resp.mode != self.mode or resp.auth_mode != self.auth_mode:
            raise FullKexProtocolError("Mode mismatch in FULL_KEX_RESP")

        init_bytes = self._init_msg.to_bytes()
        olt_auth_input = b"qrevive-kex-olt" + init_bytes + resp.body_bytes()
        if not _verify_auth(
            self.auth_mode,
            olt_auth_input,
            resp.mac_o,
            psk=self._psk,
            mldsa_pk=self._olt_mldsa_pk,
        ):
            raise FullKexAuthError("FULL_KEX_RESP authentication failed (mac_O invalid)")

        x25519_shared = _x25519_exchange(self._x25519_sk, resp.x25519_pk_o)
        if self.mode == FullKexMode.HYBRID:
            if self._mlkem_dk is None:
                raise FullKexProtocolError("Missing ML-KEM decapsulation key")
            mlkem_shared = mlkem768_decaps(self._mlkem_dk, resp.mlkem_ct)
            ikm = x25519_shared + mlkem_shared
        else:
            ikm = x25519_shared

        resp_bytes = resp.to_bytes()
        transcript = init_bytes + resp_bytes
        derived = derive_full_kex_keys(ikm, transcript)

        onu_auth_input = b"qrevive-kex-onu" + transcript
        mac_u = _sign_auth(
            self.auth_mode,
            onu_auth_input,
            psk=self._psk,
            mldsa_sk=self._onu_mldsa_sk,
        )
        fin = FullKexFin(mac_u=mac_u)
        keys = FullKexSessionKeys(
            onu_id=self.onu_id,
            mode=self.mode,
            auth_mode=self.auth_mode,
            session_key=derived.session_key,
            control_mac_key=derived.control_mac_key,
            resumption_secret=derived.resumption_secret,
            transcript_hash=derived.transcript_hash,
            epoch=0,
            rs_expiry=now + self.rs_lifetime,
            debug_x25519_sk_bytes=(
                _x25519_sk_bytes(self._x25519_sk) if self.capture_debug_x25519 else None
            ),
        )
        return fin, keys


class OltFullKexHandshake:
    """OLT-side state machine for a single FULL_KEX handshake."""

    def __init__(
        self,
        *,
        psk: Optional[bytes] = None,
        olt_mldsa_sk: Optional[bytes] = None,
        onu_mldsa_pk: Optional[bytes] = None,
        rs_lifetime: float = DEFAULT_RS_LIFETIME_S,
        capture_debug_x25519: bool = False,
    ) -> None:
        self._psk = psk
        self._olt_mldsa_sk = olt_mldsa_sk
        self._onu_mldsa_pk = onu_mldsa_pk
        self.rs_lifetime = rs_lifetime
        self.capture_debug_x25519 = capture_debug_x25519

        self._transcript: Optional[bytes] = None
        self._pending_keys: Optional[FullKexSessionKeys] = None
        self._auth_mode: Optional[AuthMode] = None

    def process_init(self, init: FullKexInit, *, now: float = 0.0) -> FullKexResp:
        """Step 2 (OLT): process FULL_KEX_INIT, derive pending keys, emit FULL_KEX_RESP."""
        x25519_sk_o = x25519.X25519PrivateKey.generate()
        x25519_pk_o = _x25519_pk_bytes(x25519_sk_o)
        x25519_shared = _x25519_exchange(x25519_sk_o, init.x25519_pk_u)

        if init.mode == FullKexMode.HYBRID:
            mlkem_ct, mlkem_shared = mlkem768_encaps(init.mlkem_ek_u)
            ikm = x25519_shared + mlkem_shared
        else:
            mlkem_ct = b""
            ikm = x25519_shared

        nonce_o = os.urandom(NONCE_LEN)
        resp_unsigned = FullKexResp(
            mode=init.mode,
            auth_mode=init.auth_mode,
            x25519_pk_o=x25519_pk_o,
            mlkem_ct=mlkem_ct,
            nonce_o=nonce_o,
            mac_o=b"",
        )
        init_bytes = init.to_bytes()
        olt_auth_input = b"qrevive-kex-olt" + init_bytes + resp_unsigned.body_bytes()
        mac_o = _sign_auth(
            init.auth_mode,
            olt_auth_input,
            psk=self._psk,
            mldsa_sk=self._olt_mldsa_sk,
        )
        resp = FullKexResp(
            mode=init.mode,
            auth_mode=init.auth_mode,
            x25519_pk_o=x25519_pk_o,
            mlkem_ct=mlkem_ct,
            nonce_o=nonce_o,
            mac_o=mac_o,
        )
        transcript = init_bytes + resp.to_bytes()
        derived = derive_full_kex_keys(ikm, transcript)

        self._transcript = transcript
        self._auth_mode = init.auth_mode
        self._pending_keys = FullKexSessionKeys(
            onu_id=init.onu_id,
            mode=init.mode,
            auth_mode=init.auth_mode,
            session_key=derived.session_key,
            control_mac_key=derived.control_mac_key,
            resumption_secret=derived.resumption_secret,
            transcript_hash=derived.transcript_hash,
            epoch=0,
            rs_expiry=now + self.rs_lifetime,
            debug_x25519_sk_bytes=(
                _x25519_sk_bytes(x25519_sk_o) if self.capture_debug_x25519 else None
            ),
        )
        return resp

    def process_fin(self, fin: FullKexFin) -> FullKexSessionKeys:
        """Step 3 (OLT): verify mac_U and commit session keys."""
        if (
            self._transcript is None
            or self._pending_keys is None
            or self._auth_mode is None
        ):
            raise FullKexProtocolError("process_init() must be called before process_fin()")

        onu_auth_input = b"qrevive-kex-onu" + self._transcript
        if not _verify_auth(
            self._auth_mode,
            onu_auth_input,
            fin.mac_u,
            psk=self._psk,
            mldsa_pk=self._onu_mldsa_pk,
        ):
            raise FullKexAuthError("FULL_KEX_FIN authentication failed (mac_U invalid)")

        keys = self._pending_keys
        self._pending_keys = None
        return keys
