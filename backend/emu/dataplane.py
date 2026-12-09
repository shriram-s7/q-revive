"""Data-plane emulator: frame-counter key activation & AES-128-CTR verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from backend.crypto.aesctr import DataPlanePacket


@dataclass
class OnuDataPlaneState:
    onu_id: str
    current_key: Optional[bytes] = None
    current_epoch: int = -1
    current_method: str = "none"
    pending_key: Optional[bytes] = None
    pending_epoch: int = -1
    pending_method: str = "none"
    activation_frame: int = -1
    frame_counter: int = 0
    seq_counter: int = 0


class DataPlaneEngine:
    """Simulates encrypted upstream/downstream data frames and key-activation handoff."""

    def __init__(self) -> None:
        self.packets_verified_ok: int = 0
        self.packets_held_no_key: int = 0
        self.packets_decrypt_failed: int = 0
        self.onus: dict[str, OnuDataPlaneState] = {}
        self.olt_keys: dict[str, tuple[bytes, int]] = {}
        self.olt_pending: dict[str, tuple[bytes, int, int]] = {}
        self.tap_callback: Optional[Callable[[int, DataPlanePacket, bytes], None]] = None

    def register_onu(self, onu_id: str) -> None:
        self.onus[onu_id] = OnuDataPlaneState(onu_id=onu_id)

    def clear_session_keys(self, onu_id: str) -> None:
        """Power outage wipes volatile session key (while RS survives in protected storage)."""
        st = self.onus[onu_id]
        st.current_key = None
        st.pending_key = None
        st.activation_frame = -1
        self.olt_keys.pop(onu_id, None)
        self.olt_pending.pop(onu_id, None)

    def schedule_key_activation(
        self,
        *,
        onu_id: str,
        session_key: bytes,
        epoch: int,
        method: str,
        lead_frames: int = 4,
    ) -> int:
        """Agree on a future frame counter `activation_frame` (Section 4.3)."""
        st = self.onus[onu_id]
        act_frame = st.frame_counter + max(1, lead_frames)
        st.pending_key = session_key
        st.pending_epoch = epoch
        st.pending_method = method
        st.activation_frame = act_frame
        self.olt_pending[onu_id] = (session_key, epoch, act_frame)
        return act_frame

    def activate_immediately(
        self,
        *,
        onu_id: str,
        session_key: bytes,
        epoch: int,
        method: str,
    ) -> None:
        st = self.onus[onu_id]
        st.current_key = session_key
        st.current_epoch = epoch
        st.current_method = method
        st.pending_key = None
        st.activation_frame = -1
        self.olt_keys[onu_id] = (session_key, epoch)
        self.olt_pending.pop(onu_id, None)

    def send_sample_frame(
        self,
        *,
        onu_id: str,
        port_id: int,
        sim_time: float,
        real_crypto: bool = True,
    ) -> bool:
        """Advance frame counter, apply activation if reached, encrypt & verify AES-128-CTR."""
        st = self.onus[onu_id]
        st.frame_counter += 1

        # Activate new key when agreed future frame counter is reached
        if st.pending_key is not None and st.frame_counter >= st.activation_frame:
            st.current_key = st.pending_key
            st.current_epoch = st.pending_epoch
            st.current_method = st.pending_method
            st.pending_key = None
            st.activation_frame = -1

        olt_pend = self.olt_pending.get(onu_id)
        if olt_pend is not None and st.frame_counter >= olt_pend[2]:
            self.olt_keys[onu_id] = (olt_pend[0], olt_pend[1])
            self.olt_pending.pop(onu_id, None)

        if st.current_key is None or onu_id not in self.olt_keys:
            self.packets_held_no_key += 1
            return False

        olt_key, olt_epoch = self.olt_keys[onu_id]
        st.seq_counter += 1

        if not real_crypto:
            if st.current_key == olt_key and st.current_epoch == olt_epoch:
                self.packets_verified_ok += 1
                return True
            self.packets_decrypt_failed += 1
            return False

        plaintext = (
            f"XGS-PON DATA onu={onu_id} port={port_id} "
            f"epoch={st.current_epoch} seq={st.seq_counter} t={sim_time:.3f}"
        ).encode("utf-8")
        pkt = DataPlanePacket.encrypt(
            onu_id=onu_id,
            key=st.current_key,
            epoch=st.current_epoch,
            seq=st.seq_counter,
            plaintext=plaintext,
            method=st.current_method,
        )
        recovered = pkt.decrypt(olt_key)
        if recovered == plaintext:
            self.packets_verified_ok += 1
            if self.tap_callback is not None:
                self.tap_callback(port_id, pkt, plaintext)
            return True
        self.packets_decrypt_failed += 1
        return False
