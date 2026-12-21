"""Strike counting, escalating bans and duplicate-message detection."""
from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict, deque
from typing import Callable, Optional

from .config import Config
from .storage import Storage

_RELOAD_EVERY = 15.0  # seconds; lets the CLI's ban/unban reach a running bot


class AbuseDetector:
    def __init__(self, cfg: Config, storage: Storage, clock: Callable[[], float] = time.time):
        self.cfg, self.storage, self._clock = cfg, storage, clock
        self._lock = threading.RLock()
        self._strikes: "OrderedDict[str, deque]" = OrderedDict()
        self._dups: "OrderedDict[str, deque]" = OrderedDict()
        now = clock()
        self._active = storage.active_bans(now)
        self._last_reload = now

    def _maybe_reload(self, now: float) -> None:
        if self.storage.persistent and now - self._last_reload >= _RELOAD_EVERY:
            self._active = self.storage.active_bans(now)
            self._last_reload = now

    def banned(self, key: str) -> float:
        """Remaining ban seconds (0 if not banned)."""
        with self._lock:
            now = self._clock()
            self._maybe_reload(now)
            until = self._active.get(key)
            if until is None:
                return 0.0
            if until <= now:
                self._active.pop(key, None)
                return 0.0
            return until - now

    def ban(self, key: str, seconds: Optional[float] = None, reason: str = "manual") -> float:
        with self._lock:
            now = self._clock()
            prev = self.storage.get_ban(key)
            level = 1
            if prev and now - prev[0] < self.cfg.ban_level_decay:
                level = prev[1] + 1
            if seconds is None:
                seconds = min(self.cfg.ban_max_seconds,
                              self.cfg.ban_base_seconds * self.cfg.ban_multiplier ** (level - 1))
            until = now + seconds
            self.storage.set_ban(key, until, level, reason)
            self._active[key] = until
            self._strikes.pop(key, None)
            return seconds

    def unban(self, key: str) -> None:
        with self._lock:
            self.storage.clear_ban(key)
            self._active.pop(key, None)
            self._strikes.pop(key, None)

    def strike(self, key: str, reason: str) -> float:
        """Record a violation. Returns ban seconds if this strike triggered a ban, else 0."""
        with self._lock:
            now = self._clock()
            dq = self._strikes.get(key)
            if dq is None:
                dq = self._strikes[key] = deque()
                if len(self._strikes) > self.cfg.max_keys:
                    self._strikes.popitem(last=False)
            else:
                self._strikes.move_to_end(key)
            while dq and now - dq[0] > self.cfg.strike_window:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.cfg.strike_threshold:
                return self.ban(key, reason=reason)
            return 0.0

    def is_duplicate(self, key: str, text: str) -> bool:
        """True when the same text was already sent `dup_limit` times inside the window."""
        digest = hashlib.blake2b(text.strip().lower().encode("utf-8", "ignore"), digest_size=8).digest()
        with self._lock:
            now = self._clock()
            dq = self._dups.get(key)
            if dq is None:
                dq = self._dups[key] = deque(maxlen=64)
                if len(self._dups) > self.cfg.max_keys:
                    self._dups.popitem(last=False)
            else:
                self._dups.move_to_end(key)
            while dq and now - dq[0][0] > self.cfg.dup_window:
                dq.popleft()
            same = sum(1 for _, d in dq if d == digest)
            dq.append((now, digest))
            return same >= self.cfg.dup_limit
