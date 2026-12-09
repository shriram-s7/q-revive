"""Deterministic discrete-event simulation clock."""

from __future__ import annotations

import heapq
import random
from dataclasses import dataclass, field
from typing import Callable


@dataclass(order=True)
class _Event:
    time: float
    seq: int
    callback: Callable[[], None] = field(compare=False)
    cancelled: bool = field(default=False, compare=False)


class SimClock:
    """Discrete-event simulation clock with deterministic FIFO tie-breaking."""

    def __init__(self, start_time: float = 0.0) -> None:
        self.now: float = start_time
        self._seq: int = 0
        self._queue: list[_Event] = []

    def schedule(self, delay: float, callback: Callable[[], None]) -> _Event:
        return self.schedule_at(self.now + max(0.0, delay), callback)

    def schedule_at(self, at_time: float, callback: Callable[[], None]) -> _Event:
        t = max(self.now, at_time)
        self._seq += 1
        ev = _Event(time=t, seq=self._seq, callback=callback)
        heapq.heappush(self._queue, ev)
        return ev

    def has_events(self) -> bool:
        while self._queue and self._queue[0].cancelled:
            heapq.heappop(self._queue)
        return bool(self._queue)

    def peek_time(self) -> float | None:
        while self._queue and self._queue[0].cancelled:
            heapq.heappop(self._queue)
        return self._queue[0].time if self._queue else None

    def step_next(self) -> bool:
        while self._queue:
            ev = heapq.heappop(self._queue)
            if ev.cancelled:
                continue
            self.now = ev.time
            ev.callback()
            return True
        return False

    def run_until(self, end_time: float, *, max_events: int = 5_000_000) -> int:
        processed = 0
        while self._queue and processed < max_events:
            ev = self._queue[0]
            if ev.cancelled:
                heapq.heappop(self._queue)
                continue
            if ev.time > end_time:
                break
            heapq.heappop(self._queue)
            self.now = ev.time
            ev.callback()
            processed += 1
        if self.now < end_time and not self._queue:
            self.now = end_time
        elif self.now < end_time and self._queue and self._queue[0].time > end_time:
            self.now = end_time
        return processed

    def run_while(
        self,
        condition: Callable[[], bool],
        *,
        max_time: float = 600.0,
        max_events: int = 5_000_000,
    ) -> int:
        processed = 0
        while self._queue and processed < max_events and condition():
            ev = heapq.heappop(self._queue)
            if ev.cancelled:
                continue
            if ev.time > max_time:
                heapq.heappush(self._queue, ev)
                self.now = max_time
                break
            self.now = ev.time
            ev.callback()
            processed += 1
        return processed


def make_rng(seed: int) -> random.Random:
    """Create a deterministic per-simulation RNG."""
    return random.Random(seed)
