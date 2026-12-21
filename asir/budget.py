"""Daily token/cost budgets (per user and global), persisted in SQLite."""
from __future__ import annotations

import threading
import time
from typing import Callable, Tuple

from .config import Config
from .storage import Storage

GLOBAL_KEY = "__global__"


class BudgetExceeded(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def estimate_tokens(text: str) -> int:
    """Conservative estimate (~3 chars/token) used to reserve budget before a call."""
    return max(1, len(text) // 3)


class Budget:
    def __init__(self, cfg: Config, storage: Storage, clock: Callable[[], float] = time.time):
        self.cfg, self.storage, self._clock = cfg, storage, clock
        self._lock = threading.Lock()
        self._pruned_day = ""

    def _day(self) -> str:
        day = time.strftime("%Y-%m-%d", time.gmtime(self._clock()))
        if day != self._pruned_day:
            self.storage.prune_usage(day)
            self._pruned_day = day
        return day

    def seconds_until_reset(self) -> float:
        now = self._clock()
        return 86400 - (now % 86400)

    def used(self, key: str) -> int:
        return self.storage.get_usage(key, self._day())

    def can_spend(self, key: str, amount: int = 0) -> Tuple[bool, str]:
        with self._lock:
            day = self._day()
            need = max(int(amount), 1)
            if self.cfg.global_daily_tokens and \
                    self.storage.get_usage(GLOBAL_KEY, day) + need > self.cfg.global_daily_tokens:
                return False, "global_budget"
            if self.cfg.user_daily_tokens and \
                    self.storage.get_usage(key, day) + need > self.cfg.user_daily_tokens:
                return False, "user_budget"
            return True, "ok"

    def charge(self, key: str, amount: int) -> None:
        if amount <= 0:
            return
        with self._lock:
            day = self._day()
            self.storage.add_usage(key, day, amount)
            self.storage.add_usage(GLOBAL_KEY, day, amount)
