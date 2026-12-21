"""Four interchangeable rate-limit algorithms. All expose allow(key, cost) -> (ok, retry_after)."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import Callable, Tuple

from .limiter import RateLimiter


class _LRU:
    def __init__(self, max_keys: int):
        self.max_keys, self.d = max_keys, OrderedDict()

    def touch(self, key, default):
        v = self.d.get(key)
        if v is None:
            v = self.d[key] = default()
            if len(self.d) > self.max_keys:
                self.d.popitem(last=False)
        else:
            self.d.move_to_end(key)
        return v

    def __len__(self):
        return len(self.d)


class SlidingWindowLimiter:
    """Exact: at most `limit` events in any `window` seconds."""
    def __init__(self, limit: int, window: float, max_keys=100_000, clock: Callable = time.monotonic):
        self.limit, self.window, self._clock = int(limit), float(window), clock
        self._lru, self._lock = _LRU(max_keys), threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float]:
        n = max(1, int(cost))
        with self._lock:
            now = self._clock()
            dq = self._lru.touch(key, deque)
            while dq and now - dq[0] >= self.window:
                dq.popleft()
            if len(dq) + n <= self.limit:
                dq.extend([now] * n)
                return True, 0.0
            need = len(dq) + n - self.limit
            return False, max(0.0, dq[min(need, len(dq)) - 1] + self.window - now)

    def __len__(self):
        return len(self._lru)


class GCRALimiter:
    """Generic Cell Rate Algorithm: smooth, one float of state per key."""
    def __init__(self, rate_per_sec: float, burst: float, max_keys=100_000, clock: Callable = time.monotonic):
        self.emission = 1.0 / rate_per_sec
        self.tolerance = self.emission * burst
        self._clock, self._lru, self._lock = clock, _LRU(max_keys), threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float]:
        with self._lock:
            now = self._clock()
            st = self._lru.touch(key, lambda: [now])
            new_tat = max(st[0], now) + self.emission * cost
            allow_at = new_tat - self.tolerance
            if now >= allow_at:
                st[0] = new_tat
                return True, 0.0
            return False, allow_at - now

    def __len__(self):
        return len(self._lru)


class LeakyBucket:
    """Queue-style: level drains at a constant rate; overflow is rejected."""
    def __init__(self, capacity: float, leak_per_sec: float, max_keys=100_000, clock: Callable = time.monotonic):
        self.capacity, self.leak, self._clock = float(capacity), float(leak_per_sec), clock
        self._lru, self._lock = _LRU(max_keys), threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, float]:
        with self._lock:
            now = self._clock()
            st = self._lru.touch(key, lambda: [0.0, now])
            st[0] = max(0.0, st[0] - (now - st[1]) * self.leak)
            st[1] = now
            if st[0] + cost <= self.capacity:
                st[0] += cost
                return True, 0.0
            return False, (st[0] + cost - self.capacity) / self.leak

    def __len__(self):
        return len(self._lru)


def make_limiter(kind: str, capacity: float, refill_per_sec: float, max_keys: int, clock: Callable):
    if kind == "token_bucket":
        return RateLimiter(capacity, refill_per_sec, max_keys, clock)
    if kind == "gcra":
        return GCRALimiter(refill_per_sec, capacity, max_keys, clock)
    if kind == "leaky_bucket":
        return LeakyBucket(capacity, refill_per_sec, max_keys, clock)
    if kind == "sliding_window":
        return SlidingWindowLimiter(capacity, capacity / refill_per_sec, max_keys, clock)
    raise ValueError(f"unknown algorithm {kind!r}")
