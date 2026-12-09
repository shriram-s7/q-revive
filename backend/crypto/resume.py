"""RESUME fast key recovery protocol with one-way RS ratcheting.

Implements Section 4.2:
  1. OLT -> ONU  RESUME_REQ  { onu_id, epoch+1, nonce_O (16 B) }
  2. ONU -> OLT  RESUME_RESP { onu_id, epoch+1, nonce_U (16 B), mac = HMAC(RS, transcript) }
  3. OLT -> ONU  RESUME_ACK  { onu_id, epoch+1, mac = HMAC(RS, transcript || "ack") }

Then both sides compute:
  - session_key = HKDF(RS, salt = nonce_O || nonce_U, info = "resume" || onu_id || epoch)
  - RS <- HKDF(RS, info = "ratchet")
  - epoch <- epoch + 1
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Optional

from backend.crypto.kdf import (
    derive_resume_control_mac_key,
    derive_resume_session_key,
    hmac_sha256,
    ratchet_rs,
    verify_hmac_sha256,
)

NONCE_LEN = 16
HMAC_LEN = 32

_MSG_RESUME_REQ = 0x11
_MSG_RESUME_RESP = 0x12
_MSG_RESUME_ACK = 0x13


class ResumeError(Exception):
    """Base error for RESUME failures (triggers fallback to FULL_KEX)."""


class RsMissingError(ResumeError):
    """Raised when Resumption Secret is missing."""


class RsExpiredError(ResumeError):
    """Raised when Resumption Secret has expired."""


class EpochRollbackError(ResumeError):
    """Raised when received epoch <= stored epoch (replay/rollback protection)."""


class ReplayDetectedError(ResumeError):
    """Raised when a replayed RESUME_RESP or RESUME_ACK is detected."""


class MacVerificationError(ResumeError):
    """Raised when HMAC verification fails during RESUME (security event)."""


def _pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def _unpack_str(buf: bytes, offset: int) -> tuple[str, int]:
    if offset + 2 > len(buf):
        raise ResumeError("Truncated string length")
    (length,) = struct.unpack("!H", buf[offset : offset + 2])
    offset += 2
    if offset + length > len(buf):
        raise ResumeError("Truncated string payload")
    return buf[offset : offset + length].decode("utf-8"), offset + length


@dataclass(frozen=True)
class ResumeReq:
    onu_id: str
    epoch: int  # Target epoch = stored_epoch + 1
    nonce_o: bytes

    def to_bytes(self) -> bytes:
        return (
            struct.pack("!B", _MSG_RESUME_REQ)
            + _pack_str(self.onu_id)
            + struct.pack("!I", self.epoch)
            + self.nonce_o
        )

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> ResumeReq:
        if len(raw) < 1 + 2 + 4 + NONCE_LEN or raw[0] != _MSG_RESUME_REQ:
            raise ResumeError("Invalid RESUME_REQ")
        onu_id, offset = _unpack_str(raw, 1)
        if offset + 4 + NONCE_LEN != len(raw):
            raise ResumeError("Invalid RESUME_REQ length")
        (epoch,) = struct.unpack("!I", raw[offset : offset + 4])
        nonce_o = raw[offset + 4 :]
        return cls(onu_id=onu_id, epoch=epoch, nonce_o=nonce_o)


@dataclass(frozen=True)
class ResumeResp:
    onu_id: str
    epoch: int
    nonce_u: bytes
    mac: bytes

    def body_bytes(self) -> bytes:
        return (
            struct.pack("!B", _MSG_RESUME_RESP)
            + _pack_str(self.onu_id)
            + struct.pack("!I", self.epoch)
            + self.nonce_u
        )

    def to_bytes(self) -> bytes:
        return self.body_bytes() + self.mac

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> ResumeResp:
        if len(raw) < 1 + 2 + 4 + NONCE_LEN + HMAC_LEN or raw[0] != _MSG_RESUME_RESP:
            raise ResumeError("Invalid RESUME_RESP")
        onu_id, offset = _unpack_str(raw, 1)
        if offset + 4 + NONCE_LEN + HMAC_LEN != len(raw):
            raise ResumeError("Invalid RESUME_RESP length")
        (epoch,) = struct.unpack("!I", raw[offset : offset + 4])
        offset += 4
        nonce_u = raw[offset : offset + NONCE_LEN]
        mac = raw[offset + NONCE_LEN :]
        return cls(onu_id=onu_id, epoch=epoch, nonce_u=nonce_u, mac=mac)


@dataclass(frozen=True)
class ResumeAck:
    onu_id: str
    epoch: int
    mac: bytes

    def to_bytes(self) -> bytes:
        return (
            struct.pack("!B", _MSG_RESUME_ACK)
            + _pack_str(self.onu_id)
            + struct.pack("!I", self.epoch)
            + self.mac
        )

    @property
    def size_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, raw: bytes) -> ResumeAck:
        if len(raw) < 1 + 2 + 4 + HMAC_LEN or raw[0] != _MSG_RESUME_ACK:
            raise ResumeError("Invalid RESUME_ACK")
        onu_id, offset = _unpack_str(raw, 1)
        if offset + 4 + HMAC_LEN != len(raw):
            raise ResumeError("Invalid RESUME_ACK length")
        (epoch,) = struct.unpack("!I", raw[offset : offset + 4])
        mac = raw[offset + 4 :]
        return cls(onu_id=onu_id, epoch=epoch, mac=mac)


@dataclass(frozen=True)
class ResumeSessionKeys:
    """Outputs established after a successful RESUME exchange."""

    onu_id: str
    epoch: int
    session_key: bytes
    control_mac_key: bytes
    next_resumption_secret: bytes
    rs_expiry: float


@dataclass
class _OnuPendingResume:
    target_epoch: int
    nonce_o: bytes
    nonce_u: bytes
    transcript: bytes


class OnuResumeState:
    """ONU-side persistent RS state and RESUME handshake handler."""

    def __init__(
        self,
        onu_id: str,
        *,
        resumption_secret: Optional[bytes] = None,
        epoch: int = 0,
        rs_expiry: float = 0.0,
    ) -> None:
        self.onu_id = onu_id
        self.resumption_secret = resumption_secret
        self.epoch = epoch
        self.rs_expiry = rs_expiry
        self._pending: Optional[_OnuPendingResume] = None

    def install_full_kex(
        self, *, resumption_secret: bytes, rs_expiry: float, epoch: int = 0
    ) -> None:
        """Install fresh RS from FULL_KEX."""
        self.resumption_secret = resumption_secret
        self.epoch = epoch
        self.rs_expiry = rs_expiry
        self._pending = None

    def clear_rs(self) -> None:
        """Drop RS (e.g. cold boot with wiped storage)."""
        self.resumption_secret = None
        self._pending = None

    def handle_req(self, req: ResumeReq, *, now: float = 0.0) -> ResumeResp:
        """Validate RESUME_REQ, check epoch/expiry, and emit RESUME_RESP."""
        if req.onu_id != self.onu_id:
            raise ResumeError(f"ONU ID mismatch: {req.onu_id} != {self.onu_id}")
        if self.resumption_secret is None:
            raise RsMissingError("No Resumption Secret stored on ONU")
        if now >= self.rs_expiry:
            raise RsExpiredError("Resumption Secret expired on ONU")
        if req.epoch <= self.epoch:
            raise EpochRollbackError(
                f"Epoch rollback rejected: received {req.epoch} <= stored {self.epoch}"
            )
        if req.epoch != self.epoch + 1:
            raise ResumeError(
                f"Unexpected epoch jump: received {req.epoch}, expected {self.epoch + 1}"
            )

        nonce_u = os.urandom(NONCE_LEN)
        resp_unsigned = ResumeResp(
            onu_id=self.onu_id,
            epoch=req.epoch,
            nonce_u=nonce_u,
            mac=b"\x00" * HMAC_LEN,
        )
        transcript = req.to_bytes() + resp_unsigned.body_bytes()
        mac = hmac_sha256(self.resumption_secret, transcript)
        resp = ResumeResp(
            onu_id=self.onu_id,
            epoch=req.epoch,
            nonce_u=nonce_u,
            mac=mac,
        )
        self._pending = _OnuPendingResume(
            target_epoch=req.epoch,
            nonce_o=req.nonce_o,
            nonce_u=nonce_u,
            transcript=transcript,
        )
        return resp

    def handle_ack(self, ack: ResumeAck) -> ResumeSessionKeys:
        """Verify RESUME_ACK, derive session key, ratchet RS, and advance epoch."""
        if self.resumption_secret is None:
            raise RsMissingError("No Resumption Secret stored on ONU")
        if self._pending is None:
            raise ReplayDetectedError("Unexpected/replayed RESUME_ACK (no pending resume)")
        if ack.onu_id != self.onu_id or ack.epoch != self._pending.target_epoch:
            raise ReplayDetectedError("RESUME_ACK identity/epoch mismatch")

        expected_input = self._pending.transcript + b"ack"
        if not verify_hmac_sha256(self.resumption_secret, expected_input, ack.mac):
            self._pending = None
            raise MacVerificationError("RESUME_ACK MAC verification failed")

        pending = self._pending
        self._pending = None

        session_key = derive_resume_session_key(
            self.resumption_secret,
            nonce_o=pending.nonce_o,
            nonce_u=pending.nonce_u,
            onu_id=self.onu_id,
            epoch=pending.target_epoch,
        )
        control_mac_key = derive_resume_control_mac_key(
            self.resumption_secret,
            nonce_o=pending.nonce_o,
            nonce_u=pending.nonce_u,
            onu_id=self.onu_id,
            epoch=pending.target_epoch,
        )
        new_rs = ratchet_rs(self.resumption_secret)
        self.resumption_secret = new_rs
        self.epoch = pending.target_epoch

        return ResumeSessionKeys(
            onu_id=self.onu_id,
            epoch=self.epoch,
            session_key=session_key,
            control_mac_key=control_mac_key,
            next_resumption_secret=new_rs,
            rs_expiry=self.rs_expiry,
        )


@dataclass
class _OltPendingResume:
    target_epoch: int
    nonce_o: bytes
    req_bytes: bytes


class OltResumeSession:
    """OLT-side per-ONU RESUME state and handshake processor."""

    def __init__(
        self,
        onu_id: str,
        *,
        resumption_secret: Optional[bytes] = None,
        epoch: int = 0,
        rs_expiry: float = 0.0,
    ) -> None:
        self.onu_id = onu_id
        self.resumption_secret = resumption_secret
        self.epoch = epoch
        self.rs_expiry = rs_expiry
        self._pending: Optional[_OltPendingResume] = None

    def install_full_kex(
        self, *, resumption_secret: bytes, rs_expiry: float, epoch: int = 0
    ) -> None:
        """Install fresh RS from FULL_KEX."""
        self.resumption_secret = resumption_secret
        self.epoch = epoch
        self.rs_expiry = rs_expiry
        self._pending = None

    def create_req(self, *, now: float = 0.0) -> ResumeReq:
        """Step 1 (OLT -> ONU): create RESUME_REQ if RS is present and valid."""
        if self.resumption_secret is None:
            raise RsMissingError("No Resumption Secret stored on OLT")
        if now >= self.rs_expiry:
            raise RsExpiredError("Resumption Secret expired on OLT")

        target_epoch = self.epoch + 1
        nonce_o = os.urandom(NONCE_LEN)
        req = ResumeReq(onu_id=self.onu_id, epoch=target_epoch, nonce_o=nonce_o)
        self._pending = _OltPendingResume(
            target_epoch=target_epoch,
            nonce_o=nonce_o,
            req_bytes=req.to_bytes(),
        )
        return req

    def handle_resp(
        self, resp: ResumeResp, *, now: float = 0.0
    ) -> tuple[ResumeAck, ResumeSessionKeys]:
        """Step 2-3 (OLT): verify RESUME_RESP, emit RESUME_ACK, derive & ratchet."""
        if self.resumption_secret is None:
            raise RsMissingError("No Resumption Secret stored on OLT")
        if now >= self.rs_expiry:
            self._pending = None
            raise RsExpiredError("Resumption Secret expired on OLT")
        if self._pending is None:
            raise ReplayDetectedError(
                "Replayed or unsolicited RESUME_RESP (no pending challenge)"
            )
        if resp.onu_id != self.onu_id:
            raise ResumeError(f"ONU ID mismatch: {resp.onu_id} != {self.onu_id}")
        if resp.epoch != self._pending.target_epoch:
            raise ReplayDetectedError(
                f"RESUME_RESP epoch mismatch (replay): {resp.epoch} != {self._pending.target_epoch}"
            )

        transcript = self._pending.req_bytes + resp.body_bytes()
        if not verify_hmac_sha256(self.resumption_secret, transcript, resp.mac):
            self._pending = None
            raise MacVerificationError("RESUME_RESP MAC verification failed")

        ack_mac = hmac_sha256(self.resumption_secret, transcript + b"ack")
        ack = ResumeAck(
            onu_id=self.onu_id,
            epoch=self._pending.target_epoch,
            mac=ack_mac,
        )

        pending = self._pending
        self._pending = None

        session_key = derive_resume_session_key(
            self.resumption_secret,
            nonce_o=pending.nonce_o,
            nonce_u=resp.nonce_u,
            onu_id=self.onu_id,
            epoch=pending.target_epoch,
        )
        control_mac_key = derive_resume_control_mac_key(
            self.resumption_secret,
            nonce_o=pending.nonce_o,
            nonce_u=resp.nonce_u,
            onu_id=self.onu_id,
            epoch=pending.target_epoch,
        )
        new_rs = ratchet_rs(self.resumption_secret)
        self.resumption_secret = new_rs
        self.epoch = pending.target_epoch

        keys = ResumeSessionKeys(
            onu_id=self.onu_id,
            epoch=self.epoch,
            session_key=session_key,
            control_mac_key=control_mac_key,
            next_resumption_secret=new_rs,
            rs_expiry=self.rs_expiry,
        )
        return ack, keys
