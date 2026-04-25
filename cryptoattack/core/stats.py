"""Thread-safe runtime statistics for attack simulations."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class AttackStats:
    """Collect attack attempts and timing information."""

    total_candidates: int | None = None
    started_at: float = field(default_factory=time.perf_counter)
    attempts: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def increment(self, amount: int = 1) -> None:
        """Increase the attempt counter."""
        with self._lock:
            self.attempts += amount

    @property
    def elapsed(self) -> float:
        """Return elapsed time in seconds."""
        return max(time.perf_counter() - self.started_at, 0.000001)

    @property
    def hashes_per_second(self) -> float:
        """Return average hash attempts per second."""
        with self._lock:
            attempts = self.attempts
        return attempts / self.elapsed

    @property
    def estimated_remaining_seconds(self) -> float | None:
        """Estimate remaining runtime from total candidates and current rate."""
        if self.total_candidates is None:
            return None
        rate = self.hashes_per_second
        if rate <= 0:
            return None
        with self._lock:
            remaining = max(self.total_candidates - self.attempts, 0)
        return remaining / rate


def format_seconds(seconds: float | None) -> str:
    """Format seconds as a compact human-readable duration."""
    if seconds is None:
        return "unknown"
    if seconds < 1:
        return "<1s"

    remaining = int(seconds)
    hours, remaining = divmod(remaining, 3600)
    minutes, secs = divmod(remaining, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"
