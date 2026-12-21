"""Circuit breaker: stop hammering an upstream that is failing."""
from __future__ import annotations

import threading
import time
from typing import Callable, Tuple


class CircuitBreaker:
    CLOSED, OPEN, HALF_OPEN = "closed", "open", "half_open"

    def __init__(self, failure_threshold: int = 5, recovery_timeout: float = 30.0,
                 clock: Callable[[], float] = time.monotonic):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._clock = clock
        self._lock = threading.Lock()
        self.state = self.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._probing = False

    def allow(self) -> Tuple[bool, float]:
        with self._lock:
            now = self._clock()
            if self.state == self.OPEN:
                remaining = self.recovery_timeout - (now - self._opened_at)
                if remaining > 0:
                    return False, remaining
                self.state, self._probing = self.HALF_OPEN, False
            if self.state == self.HALF_OPEN:
                if self._probing:          # only one trial request at a time
                    return False, 1.0
                self._probing = True
            return True, 0.0

    def success(self) -> None:
        with self._lock:
            self.state, self._failures, self._probing = self.CLOSED, 0, False

    def failure(self) -> None:
        with self._lock:
            if self.state == self.HALF_OPEN:
                self._trip()
                return
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._trip()

    def neutral(self) -> None:
        """The call ended without telling us anything about upstream health."""
        with self._lock:
            self._probing = False

    def _trip(self) -> None:
        self.state, self._opened_at, self._probing = self.OPEN, self._clock(), False
