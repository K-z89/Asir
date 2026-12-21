"""Robotic-timing detector: humans are irregular, scripts are metronomes."""
from __future__ import annotations

import statistics
import threading
import time
from collections import OrderedDict, deque
from typing import Callable


class RoboticDetector:
    def __init__(self, samples: int = 8, max_cv: float = 0.03, max_mean: float = 5.0,
                 max_keys: int = 100_000, clock: Callable[[], float] = time.monotonic):
        self.samples, self.max_cv, self.max_mean = samples, max_cv, max_mean
        self.max_keys, self._clock = max_keys, clock
        self._d: "OrderedDict[str, deque]" = OrderedDict()
        self._lock = threading.Lock()

    def observe(self, key: str) -> bool:
        with self._lock:
            now = self._clock()
            dq = self._d.get(key)
            if dq is None:
                dq = self._d[key] = deque(maxlen=self.samples)
                if len(self._d) > self.max_keys:
                    self._d.popitem(last=False)
            else:
                self._d.move_to_end(key)
            dq.append(now)
            if len(dq) < self.samples:
                return False
            gaps = [b - a for a, b in zip(dq, list(dq)[1:])]
            mean = statistics.fmean(gaps)
            if mean <= 0 or mean > self.max_mean:
                return False
            return statistics.pstdev(gaps) / mean < self.max_cv
