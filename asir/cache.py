"""TTL + LRU cache: identical prompts are answered without a paid call."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Tuple


class TTLCache:
    def __init__(self, ttl: float = 300.0, max_items: int = 2000, clock: Callable[[], float] = time.monotonic):
        self.ttl, self.max_items, self._clock = ttl, max_items, clock
        self._d: "OrderedDict[str, tuple]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Tuple[bool, Any]:
        with self._lock:
            item = self._d.get(key)
            if item is None:
                return False, None
            if item[0] <= self._clock():
                del self._d[key]
                return False, None
            self._d.move_to_end(key)
            return True, item[1]

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._d[key] = (self._clock() + self.ttl, value)
            self._d.move_to_end(key)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)
