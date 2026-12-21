"""Attack-mode detector: flips on when traffic spikes or most of it is being blocked."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Optional

from .config import Config


class AttackMode:
    def __init__(self, cfg: Config, clock: Callable[[], float] = time.monotonic):
        self.cfg, self._clock = cfg, clock
        self._buckets: deque = deque()     # [second, allowed, blocked]
        self._lock = threading.Lock()
        self.active = False
        self.started_at = 0.0
        self._calm_since = 0.0

    def record(self, allowed: bool) -> Optional[str]:
        """Returns 'started' / 'ended' on a state change, else None."""
        if not self.cfg.attack_enabled:
            return None
        with self._lock:
            now = self._clock()
            sec = int(now)
            if self._buckets and self._buckets[-1][0] == sec:
                self._buckets[-1][1 if allowed else 2] += 1
            else:
                self._buckets.append([sec, int(allowed), int(not allowed)])
            while self._buckets and now - self._buckets[0][0] > self.cfg.attack_window:
                self._buckets.popleft()
            ok = sum(b[1] for b in self._buckets)
            bad = sum(b[2] for b in self._buckets)
            total = ok + bad
            hot = total >= self.cfg.attack_min_requests and (
                total / self.cfg.attack_window >= self.cfg.attack_trigger_rps
                or bad / total >= self.cfg.attack_blocked_ratio)
            if hot:
                self._calm_since = 0.0
                if not self.active:
                    self.active, self.started_at = True, now
                    return "started"
            elif self.active:
                if self._calm_since == 0.0:
                    self._calm_since = now
                elif now - self._calm_since >= self.cfg.attack_cooldown:
                    self.active, self._calm_since = False, 0.0
                    return "ended"
            return None
