"""Passive fibre tap on a chosen PON segment + sealed X25519 debug store."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from backend.crypto.aesctr import DataPlanePacket
from backend.crypto.fullkex import FullKexMode


@dataclass
class TappedControlRecord:
    time: float
    port_id: int
    onu_id: str
    direction: str
    msg_type: str
    raw_bytes: bytes

    def to_summary(self) -> dict[str, Any]:
        return {
            "time": round(self.time, 4),
            "port_id": self.port_id,
            "onu_id": self.onu_id,
            "direction": self.direction,
            "msg_type": self.msg_type,
            "size_bytes": len(self.raw_bytes),
            "hex_preview": self.raw_bytes[:24].hex(),
        }


class SealedX25519DebugStore:
    """SIMULATION-ONLY store holding ephemeral X25519 private keys for the quantum oracle.

    Used exclusively to emulate a future large-scale quantum computer breaking X25519
    while remaining unable to break ML-KEM-768.
    """

    def __init__(self) -> None:
        self._onu_sks: dict[str, list[tuple[bytes, FullKexMode]]] = {}
        self._olt_sks: dict[str, list[tuple[bytes, FullKexMode]]] = {}

    def record_onu_x25519(self, onu_id: str, sk_bytes: bytes, mode: FullKexMode) -> None:
        self._onu_sks.setdefault(onu_id, []).append((sk_bytes, mode))

    def record_olt_x25519(self, onu_id: str, sk_bytes: bytes, mode: FullKexMode) -> None:
        self._olt_sks.setdefault(onu_id, []).append((sk_bytes, mode))

    def get_olt_keys(self, onu_id: str) -> list[tuple[bytes, FullKexMode]]:
        return list(self._olt_sks.get(onu_id, []))

    def get_onu_keys(self, onu_id: str) -> list[tuple[bytes, FullKexMode]]:
        return list(self._onu_sks.get(onu_id, []))


@dataclass
class PassiveFibreTap:
    """Passive optical splitter tap recording control and encrypted data frames."""

    target_port_id: Optional[int] = 0
    recording: bool = True
    control_records: list[TappedControlRecord] = field(default_factory=list)
    data_packets: list[DataPlanePacket] = field(default_factory=list)
    plaintext_samples_count: int = 0

    def record_control(
        self,
        time: float,
        port_id: int,
        onu_id: str,
        direction: str,
        msg_type: str,
        raw_bytes: bytes,
    ) -> None:
        if not self.recording:
            return
        if self.target_port_id is not None and port_id != self.target_port_id:
            return
        self.control_records.append(
            TappedControlRecord(
                time=time,
                port_id=port_id,
                onu_id=onu_id,
                direction=direction,
                msg_type=msg_type,
                raw_bytes=raw_bytes,
            )
        )

    def record_data_packet(
        self, port_id: int, packet: DataPlanePacket, _plaintext: bytes
    ) -> None:
        if not self.recording:
            return
        if self.target_port_id is not None and port_id != self.target_port_id:
            return
        self.data_packets.append(packet)
        self.plaintext_samples_count += 1

    def stats(self) -> dict[str, Any]:
        return {
            "target_port_id": self.target_port_id,
            "recording": self.recording,
            "control_messages": len(self.control_records),
            "data_packets": len(self.data_packets),
            "unique_onus": len({r.onu_id for r in self.control_records} | {p.onu_id for p in self.data_packets}),
        }
