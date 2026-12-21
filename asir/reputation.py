"""Per-user trust score 0..100. Good behaviour slowly earns it, violations burn it fast."""
from __future__ import annotations

import threading
from collections import OrderedDict


class Reputation:
    def __init__(self, start: float = 50.0, max_keys: int = 100_000):
        self.start, self.max_keys = start, max_keys
        self._d: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()

    def score(self, key: str) -> float:
        with self._lock:
            return self._d.get(key, self.start)

    def _set(self, key: str, value: float) -> None:
        self._d[key] = max(0.0, min(100.0, value))
        self._d.move_to_end(key)
        if len(self._d) > self.max_keys:
            self._d.popitem(last=False)

    def good(self, key: str, amount: float = 0.1) -> None:
        with self._lock:
            self._set(key, self._d.get(key, self.start) + amount)

    def bad(self, key: str, amount: float = 10.0) -> None:
        with self._lock:
            self._set(key, self._d.get(key, self.start) - amount)
