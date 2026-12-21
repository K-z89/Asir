"""Pool of API keys: rotate, cool down rate-limited keys, drop revoked ones."""
from __future__ import annotations

import inspect
import threading
import time
from typing import Any, Callable, Dict, List

from .upstream import _status, classify


class NoKeyAvailable(Exception):
    def __init__(self, retry_after: float):
        super().__init__(f"no API key available, retry in {retry_after:.1f}s")
        self.retry_after = retry_after


def mask(key: str) -> str:
    return key[:4] + "…" + key[-3:] if len(key) > 10 else "***"


class KeyPool:
    def __init__(self, keys: List[str], clock: Callable[[], float] = time.monotonic):
        if not keys:
            raise ValueError("KeyPool needs at least one key")
        self._clock, self._lock = clock, threading.Lock()
        self._st: Dict[str, Dict[str, Any]] = {k: {"until": 0.0, "dead": False, "used": 0} for k in keys}

    def acquire(self) -> str:
        with self._lock:
            now = self._clock()
            ready = [(s["used"], k) for k, s in self._st.items() if not s["dead"] and s["until"] <= now]
            if not ready:
                alive = [s["until"] - now for s in self._st.values() if not s["dead"]]
                raise NoKeyAvailable(min(alive) if alive else float("inf"))
            _, key = min(ready)
            self._st[key]["used"] += 1
            return key

    def cooldown(self, key: str, seconds: float) -> None:
        with self._lock:
            self._st[key]["until"] = self._clock() + seconds

    def kill(self, key: str) -> None:
        with self._lock:
            self._st[key]["dead"] = True

    def stats(self) -> Dict[str, Dict[str, Any]]:
        now = self._clock()
        return {mask(k): {"used": s["used"], "dead": s["dead"],
                          "cooldown": max(0.0, round(s["until"] - now, 1))} for k, s in self._st.items()}

    async def call(self, fn: Callable, *args: Any, **kwargs: Any) -> Any:
        """Calls fn(*args, api_key=<key>, **kwargs), failing over across keys."""
        last: Exception = NoKeyAvailable(0)
        for _ in range(len(self._st)):
            key = self.acquire()
            try:
                res = fn(*args, api_key=key, **kwargs)
                return await res if inspect.isawaitable(res) else res
            except Exception as exc:
                kind, ra = classify(exc)
                if kind == "rate":
                    self.cooldown(key, ra or 1.0)
                elif _status(exc) in (401, 403):
                    self.kill(key)
                else:
                    raise
                last = exc
        raise last
