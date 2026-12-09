"""Multi-core OLT and single-core ONU CPU time model."""

from __future__ import annotations

import heapq
from typing import Callable

from backend.emu.clock import SimClock


class CpuPool:
    """Models N crypto worker cores in simulated time."""

    def __init__(self, clock: SimClock, *, num_cores: int = 4, cpu_factor: float = 1.0) -> None:
        self.clock = clock
        self.num_cores = max(1, num_cores)
        self.cpu_factor = max(0.01, cpu_factor)
        self._core_free_at: list[float] = [0.0] * self.num_cores
        heapq.heapify(self._core_free_at)
        self.total_busy_s: float = 0.0
        self.total_ops: int = 0
        # Windowed busy accounting for instantaneous CPU % metric
        self._window_busy_s: float = 0.0
        self._window_start_t: float = 0.0

    def submit(self, base_cost_s: float, on_done: Callable[[], None]) -> float:
        """Schedule a crypto job of `base_cost_s * cpu_factor` on the earliest free core."""
        now = self.clock.now
        earliest = heapq.heappop(self._core_free_at)
        start = max(now, earliest)
        duration = base_cost_s * self.cpu_factor
        finish = start + duration
        heapq.heappush(self._core_free_at, finish)

        self.total_busy_s += duration
        self.total_ops += 1
        self._window_busy_s += duration

        self.clock.schedule_at(finish, on_done)
        return finish

    def sample_utilization_pct(self) -> float:
        """Return recent average CPU utilization % across all cores since last sample."""
        now = self.clock.now
        dt = now - self._window_start_t
        if dt <= 1e-6:
            return 0.0
        pct = (self._window_busy_s / (dt * self.num_cores)) * 100.0
        self._window_busy_s = 0.0
        self._window_start_t = now
        return min(100.0, max(0.0, pct))
