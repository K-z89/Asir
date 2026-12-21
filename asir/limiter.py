"""Token-bucket rate limiter with a hard cap on tracked keys (LRU)."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Callable, Tuple


class RateLimiter:
    def __init__(self, capacity: float, refill_per_sec: float,
                 max_keys: int = 100_000, clock: Callable[[], float] = time.monotonic):
        if capacity <= 0 or refill_per_sec <= 0:
            raise ValueError("capacity and refill_per_sec must be > 0")
        self.capacity = float(capacity)
        self.refill = float(refill_per_sec)
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: "OrderedDict[str, list]" = OrderedDict()

    def _entry(self, key: str, now: float) -> list:
        e = self._buckets.get(key)
        if e is None:
            e = [self.capacity, now]
            self._buckets[key] = e
            if len(self._buckets) > self.max_keys:  # bounded memory under key-spray attacks
                self._buckets.popitem(last=False)
        else:
            e[0] = min(self.capacity, e[0] + (now - e[1]) * self.refill)
            e[1] = now
            self._buckets.move_to_end(key)
        return e

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float]:
        """Consume `cost` tokens if available. Returns (allowed, retry_after_seconds)."""
        with self._lock:
            e = self._entry(key, self._clock())
            if e[0] >= cost:
                e[0] -= cost
                return True, 0.0
            return False, (cost - e[0]) / self.refill

    def reserve(self, key: str, cost: float = 1.0) -> float:
        """Always consume; return how long the caller must wait before proceeding."""
        with self._lock:
            e = self._entry(key, self._clock())
            e[0] -= cost
            return 0.0 if e[0] >= 0 else -e[0] / self.refill

    def __len__(self) -> int:
        return len(self._buckets)
