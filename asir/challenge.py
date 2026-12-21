"""Tiny human check (arithmetic). Accepts Persian/Arabic digits too."""
from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from typing import Callable

from .config import Config

_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


class ChallengeManager:
    def __init__(self, cfg: Config, clock: Callable[[], float] = time.monotonic):
        self.cfg, self._clock = cfg, clock
        self._pending: "OrderedDict[str, list]" = OrderedDict()   # key -> [answer, expires, attempts]
        self._verified: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()

    def _trim(self, od: OrderedDict) -> None:
        while len(od) > self.cfg.max_keys:
            od.popitem(last=False)

    def issue(self, key: str) -> str:
        a, b = secrets.randbelow(15) + 3, secrets.randbelow(9) + 2
        op = secrets.choice("+-*")
        answer = {"+": a + b, "-": a - b, "*": a * b}[op]
        with self._lock:
            self._pending[key] = [str(answer), self._clock() + self.cfg.challenge_ttl, 0]
            self._trim(self._pending)
        return f"🤖 برای تأیید انسان بودن جواب بده / Human check: {a} {op} {b} = ?"

    def pending(self, key: str) -> bool:
        with self._lock:
            p = self._pending.get(key)
            if p and p[1] <= self._clock():
                del self._pending[key]
                return False
            return p is not None

    def verify(self, key: str, text: str) -> str:
        """-> ok | wrong | failed (attempts exhausted) | none (nothing pending / expired)"""
        with self._lock:
            p = self._pending.get(key)
            if not p or p[1] <= self._clock():
                self._pending.pop(key, None)
                return "none"
            if text.strip().translate(_DIGITS) == p[0]:
                del self._pending[key]
                self._verified[key] = self._clock() + self.cfg.verified_ttl
                self._trim(self._verified)
                return "ok"
            p[2] += 1
            if p[2] >= self.cfg.challenge_attempts:
                del self._pending[key]
                return "failed"
            return "wrong"

    def is_verified(self, key: str) -> bool:
        with self._lock:
            exp = self._verified.get(key)
            if exp is not None and exp <= self._clock():
                del self._verified[key]
                return False
            return exp is not None
