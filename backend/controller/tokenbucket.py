"""Simulated-time token buckets and priority-aware control-plane scheduler."""

from __future__ import annotations

from dataclasses import dataclass

from backend.controller.policies import PolicyConfig, Tier


@dataclass
class SimTokenBucket:
    """Deterministic simulated-time token bucket."""

    rate_per_sec: float
    capacity: float
    tokens: float
    last_time: float = 0.0

    @classmethod
    def create(cls, rate_per_sec: float, burst_seconds: float = 0.25) -> SimTokenBucket:
        cap = max(rate_per_sec * burst_seconds, 1.0)
        return cls(rate_per_sec=rate_per_sec, capacity=cap, tokens=cap, last_time=0.0)

    def _refill(self, now: float) -> None:
        if now > self.last_time:
            dt = now - self.last_time
            self.tokens = min(self.capacity, self.tokens + dt * self.rate_per_sec)
            self.last_time = now

    def time_until_available(self, amount: float, now: float) -> float:
        """Return simulated seconds until `amount` tokens are available (0.0 if ready)."""
        self._refill(now)
        if amount <= self.tokens:
            return 0.0
        if self.rate_per_sec <= 0.0:
            return float("inf")
        deficit = amount - self.tokens
        return deficit / self.rate_per_sec

    def try_consume(self, amount: float, now: float) -> bool:
        """Consume `amount` tokens if available; return True on success."""
        self._refill(now)
        if amount <= self.tokens:
            self.tokens -= amount
            return True
        return False

    def force_consume(self, amount: float, now: float) -> None:
        """Consume tokens (may dip slightly if burst > capacity)."""
        self._refill(now)
        self.tokens = max(0.0, self.tokens - amount)


class ControlScheduler:
    """Per-OLT, per-port, and per-tier token-bucket admission scheduler for Q-Revive."""

    def __init__(self, policy: PolicyConfig, num_ports: int) -> None:
        self.policy = policy
        self.num_ports = num_ports

        olt_bps = policy.effective_olt_bytes_per_sec(num_ports)
        olt_fps = policy.effective_olt_frames_per_sec(num_ports)

        # Aggregate OLT buckets (burst window 0.2s)
        self.olt_bytes = SimTokenBucket.create(olt_bps, burst_seconds=0.2)
        self.olt_frames = SimTokenBucket.create(olt_fps, burst_seconds=0.2)

        # Tier-specific OLT token buckets:
        # - Queues 1..4 share aggregate OLT capacity via strict priority ordering (work-conserving).
        # - Queue 5 (deferred PQC refresh) is strictly rate-limited to leftover budget.
        self.tier_bytes: dict[int, SimTokenBucket] = {
            int(Tier.TIER1): SimTokenBucket.create(olt_bps, burst_seconds=0.3),
            int(Tier.TIER2): SimTokenBucket.create(olt_bps, burst_seconds=0.25),
            int(Tier.TIER3): SimTokenBucket.create(olt_bps, burst_seconds=0.25),
            4: SimTokenBucket.create(olt_bps, burst_seconds=0.2),
            5: SimTokenBucket.create(
                olt_bps * max(policy.deferred_refresh_budget_share, 0.15), burst_seconds=0.2
            ),
        }

        # Per-port buckets
        self.port_bytes: dict[int, SimTokenBucket] = {
            p: SimTokenBucket.create(policy.port_bytes_per_sec, burst_seconds=0.25)
            for p in range(num_ports)
        }
        self.port_frames: dict[int, SimTokenBucket] = {
            p: SimTokenBucket.create(policy.port_frames_per_sec, burst_seconds=0.25)
            for p in range(num_ports)
        }

    def next_ready_delay(
        self,
        *,
        port_id: int,
        tier_queue: int,
        num_bytes: int,
        num_frames: int,
        now: float,
    ) -> float:
        """Compute minimum simulated wait until all governing buckets allow transmission."""
        pb = self.port_bytes[port_id]
        pf = self.port_frames[port_id]
        tb = self.tier_bytes.get(tier_queue, self.tier_bytes[4])

        # Cap single-message burst against bucket capacity so huge messages don't deadlock
        b_amt = min(float(num_bytes), pb.capacity, self.olt_bytes.capacity, tb.capacity)
        f_amt = min(float(num_frames), pf.capacity, self.olt_frames.capacity)

        delays = [
            self.olt_bytes.time_until_available(b_amt, now),
            self.olt_frames.time_until_available(f_amt, now),
            pb.time_until_available(b_amt, now),
            pf.time_until_available(f_amt, now),
        ]
        # Tier 1 is never throttled by its own tier bucket if aggregate/port has spare room,
        # while Tier 2/3/4 respect their tier shaping bucket.
        if tier_queue > int(Tier.TIER1):
            delays.append(tb.time_until_available(b_amt, now))
        return max(delays)

    def consume(
        self,
        *,
        port_id: int,
        tier_queue: int,
        num_bytes: int,
        num_frames: int,
        now: float,
    ) -> None:
        pb = self.port_bytes[port_id]
        pf = self.port_frames[port_id]
        tb = self.tier_bytes.get(tier_queue, self.tier_bytes[4])

        b_amt = min(float(num_bytes), pb.capacity, self.olt_bytes.capacity, tb.capacity)
        f_amt = min(float(num_frames), pf.capacity, self.olt_frames.capacity)

        self.olt_bytes.force_consume(b_amt, now)
        self.olt_frames.force_consume(f_amt, now)
        pb.force_consume(b_amt, now)
        pf.force_consume(f_amt, now)
        tb.force_consume(b_amt, now)
