"""Control-channel emulator: fragmentation, per-port/per-OLT limits, queuing, loss."""

from __future__ import annotations

import heapq
import math
import random
from dataclasses import dataclass, field
from typing import Callable, Optional

from backend.controller.policies import PolicyConfig
from backend.controller.tokenbucket import ControlScheduler
from backend.emu.clock import SimClock


@dataclass(order=True)
class _QueuedMsg:
    priority: tuple[int, int]
    seq: int
    enqueued_at: float = field(compare=False)
    onu_id: str = field(compare=False)
    port_id: int = field(compare=False)
    direction: str = field(compare=False)  # "up" (ONU->OLT) or "down" (OLT->ONU)
    msg_type: str = field(compare=False)
    raw_bytes: bytes = field(compare=False)
    num_frames: int = field(compare=False)
    deliver_cb: Callable[[bytes], None] = field(compare=False)


class ControlChannel:
    """Emulates the fragmented, bandwidth-limited PON control plane (PLOAM/OMCI)."""

    def __init__(
        self,
        *,
        clock: SimClock,
        policy: PolicyConfig,
        rng: random.Random,
        num_ports: int,
        mode: str,  # "naive" or "qrevive"
    ) -> None:
        self.clock = clock
        self.policy = policy
        self.rng = rng
        self.num_ports = max(1, num_ports)
        self.mode = mode

        self._seq = 0
        self._queue: list[_QueuedMsg] = []
        self._queued_frames: int = 0
        self._queued_by_tier: dict[int, int] = {}
        self._draining: bool = False
        self._olt_busy_until: float = 0.0
        self._port_busy_until: dict[int, float] = {p: 0.0 for p in range(self.num_ports)}

        self._olt_bps = policy.effective_olt_bytes_per_sec(self.num_ports)
        self._olt_fps = policy.effective_olt_frames_per_sec(self.num_ports)
        self._max_queue_frames = self.num_ports * policy.olt_max_queue_frames_per_port

        self.scheduler = (
            ControlScheduler(policy, self.num_ports) if mode == "qrevive" else None
        )

        # Counters & windowed rate tracking
        self.total_messages_sent: int = 0
        self.total_frames_sent: int = 0
        self.total_bytes_sent: int = 0
        self.total_dropped_loss: int = 0
        self.total_dropped_congestion: int = 0

        self._win_msgs: int = 0
        self._win_bytes: int = 0
        self._win_start_t: float = 0.0

        # Optional hooks for Packet Inspector & Attacker Passive Tap
        self.on_packet_event: Optional[
            Callable[[float, str, int, str, str, bytes, int, bool], None]
        ] = None
        self.on_wire_tap: Optional[
            Callable[[float, int, str, str, str, bytes], None]
        ] = None

    def send(
        self,
        *,
        onu_id: str,
        port_id: int,
        direction: str,
        msg_type: str,
        raw_bytes: bytes,
        tier_queue: int,
        deliver_cb: Callable[[bytes], None],
    ) -> bool:
        """Fragment and enqueue a control message onto the emulated PON channel."""
        size_bytes = len(raw_bytes)
        num_frames = max(1, math.ceil(size_bytes / self.policy.frame_payload_bytes))

        # Naive mode tail-drop when finite OLT control queue overflows
        if self.mode == "naive" and (
            self._queued_frames + num_frames > self._max_queue_frames
        ):
            self.total_dropped_congestion += 1
            if self.on_packet_event is not None:
                self.on_packet_event(
                    self.clock.now,
                    onu_id,
                    port_id,
                    direction,
                    msg_type,
                    raw_bytes,
                    num_frames,
                    True,
                )
            return False

        # Random channel bit/burst error loss (per-message or per-frame approximation)
        if self.policy.loss_prob > 0.0:
            # Probability that at least one fragment is lost (capped for fairness)
            p_drop = 1.0 - ((1.0 - self.policy.loss_prob) ** min(num_frames, 8))
            if self.rng.random() < p_drop:
                self.total_dropped_loss += 1
                if self.on_packet_event is not None:
                    self.on_packet_event(
                        self.clock.now,
                        onu_id,
                        port_id,
                        direction,
                        msg_type,
                        raw_bytes,
                        num_frames,
                        True,
                    )
                return False

        self._seq += 1
        # Complete in-flight handshakes (RESP/FIN/ACK) ahead of new INIT/REQ at same tier
        phase_rank = 1 if msg_type in ("FULL_KEX_INIT", "RESUME_REQ") else 0
        priority = (0, phase_rank) if self.mode == "naive" else (tier_queue, phase_rank)
        item = _QueuedMsg(
            priority=priority,
            seq=self._seq,
            enqueued_at=self.clock.now,
            onu_id=onu_id,
            port_id=port_id,
            direction=direction,
            msg_type=msg_type,
            raw_bytes=raw_bytes,
            num_frames=num_frames,
            deliver_cb=deliver_cb,
        )
        heapq.heappush(self._queue, item)
        self._queued_frames += num_frames
        self._queued_by_tier[item.priority[0]] = self._queued_by_tier.get(item.priority[0], 0) + num_frames
        self._schedule_drain()
        return True

    def _schedule_drain(self, delay: float = 0.0) -> None:
        if not self._draining and self._queue:
            self._draining = True
            self.clock.schedule(delay, self._drain_one)

    def _drain_one(self) -> None:
        self._draining = False
        now = self.clock.now

        while self._queue:
            top = self._queue[0]
            # In Naive mode, discard frames that already missed the ONU timeout window
            if self.mode == "naive" and (
                now - top.enqueued_at > self.policy.naive_timeout_s * 1.25
            ):
                heapq.heappop(self._queue)
                self._queued_frames -= top.num_frames
                self._queued_by_tier[top.priority[0]] -= top.num_frames
                self.total_dropped_congestion += 1
                continue

            size_bytes = len(top.raw_bytes)
            port_id = top.port_id

            # Compute serialization/token wait before this message can transmit
            wait_s = max(
                0.0,
                self._olt_busy_until - now,
                self._port_busy_until[port_id] - now,
            )
            if self.scheduler is not None:
                tb_wait = self.scheduler.next_ready_delay(
                    port_id=port_id,
                    tier_queue=top.priority[0],
                    num_bytes=size_bytes,
                    num_frames=top.num_frames,
                    now=now,
                )
                if tb_wait > wait_s:
                    wait_s = tb_wait

            if wait_s > 1e-6:
                self._schedule_drain(wait_s)
                return

            # Pop and transmit
            msg = heapq.heappop(self._queue)
            self._queued_frames -= msg.num_frames
            self._queued_by_tier[msg.priority[0]] -= msg.num_frames
            size_bytes = len(msg.raw_bytes)

            if self.scheduler is not None:
                self.scheduler.consume(
                    port_id=msg.port_id,
                    tier_queue=msg.priority[0],
                    num_bytes=size_bytes,
                    num_frames=msg.num_frames,
                    now=now,
                )

            tx_olt = max(
                size_bytes / self._olt_bps,
                msg.num_frames / self._olt_fps,
            )
            tx_port = max(
                size_bytes / self.policy.port_bytes_per_sec,
                msg.num_frames / self.policy.port_frames_per_sec,
            )
            self._olt_busy_until = now + tx_olt
            self._port_busy_until[msg.port_id] = now + tx_port

            self.total_messages_sent += 1
            self.total_frames_sent += msg.num_frames
            self.total_bytes_sent += size_bytes
            self._win_msgs += 1
            self._win_bytes += size_bytes

            deliver_at = now + max(tx_olt, tx_port) + (self.policy.base_rtt_s * 0.5)
            if self.on_packet_event is not None:
                self.on_packet_event(
                    now,
                    msg.onu_id,
                    msg.port_id,
                    msg.direction,
                    msg.msg_type,
                    msg.raw_bytes,
                    msg.num_frames,
                    False,
                )
            if self.on_wire_tap is not None:
                self.on_wire_tap(
                    now,
                    msg.port_id,
                    msg.onu_id,
                    msg.direction,
                    msg.msg_type,
                    msg.raw_bytes,
                )

            cb = msg.deliver_cb
            payload = msg.raw_bytes
            self.clock.schedule_at(deliver_at, lambda c=cb, p=payload: c(p))

            # Schedule next drain immediately after OLT serialization slot
            if self._queue:
                self._schedule_drain(tx_olt)
            return

    def estimated_queue_delay_s(self, tier_queue: int | None = None) -> float:
        """Estimated time until a message of `tier_queue` priority gets through the current
        control-plane backlog (only frames of equal or higher priority count). Q-Revive ONUs
        use it to size adaptive timeouts, so they do not retransmit messages that are merely queued."""
        if self._olt_bps <= 0:
            return 0.0
        if tier_queue is None:
            frames = self._queued_frames
        else:
            frames = sum(v for k, v in self._queued_by_tier.items() if k <= tier_queue)
        return (frames * self.policy.frame_payload_bytes) / self._olt_bps

    def sample_rates(self) -> tuple[float, float]:
        """Return (messages_per_sec, bytes_per_sec) since previous sample."""
        now = self.clock.now
        dt = now - self._win_start_t
        if dt <= 1e-6:
            return 0.0, 0.0
        mps = self._win_msgs / dt
        bps = self._win_bytes / dt
        self._win_msgs = 0
        self._win_bytes = 0
        self._win_start_t = now
        return mps, bps
