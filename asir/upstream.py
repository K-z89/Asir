"""Safe outgoing calls: rate limit, concurrency cap, 429 handling, retries, circuit breaker."""
from __future__ import annotations

import asyncio
import inspect
import random
import threading
import time
from typing import Any, Callable, Optional, Tuple

from .breaker import CircuitBreaker
from .config import Config
from .limiter import RateLimiter


class CircuitOpen(Exception):
    """The upstream looks down; calls are rejected locally for `retry_after` seconds."""
    def __init__(self, retry_after: float):
        super().__init__(f"circuit open, retry in {retry_after:.1f}s")
        self.retry_after = retry_after


def _status(exc: BaseException) -> Optional[int]:
    for obj in (exc, getattr(exc, "response", None)):
        if obj is None:
            continue
        for attr in ("status", "status_code", "http_status", "code"):
            v = getattr(obj, attr, None)
            if isinstance(v, int) and 100 <= v < 600:
                return v
    return None


def _header_retry_after(exc: BaseException) -> Optional[float]:
    headers = getattr(getattr(exc, "response", None), "headers", None)
    if headers:
        try:
            v = headers.get("Retry-After") or headers.get("retry-after")
            return float(v) if v is not None else None
        except (TypeError, ValueError):
            return None
    return None


def classify(exc: BaseException) -> Tuple[str, float]:
    """Returns ('rate', wait) | ('transient', 0) | ('fatal', 0)."""
    ra = getattr(exc, "retry_after", None)
    if ra is None:
        params = getattr(exc, "parameters", None)
        if isinstance(params, dict):
            ra = params.get("retry_after")
    if ra is not None:
        try:
            if hasattr(ra, "total_seconds"):
                ra = ra.total_seconds()
            return "rate", max(0.0, float(ra))
        except (TypeError, ValueError):
            pass
    status = _status(exc)
    name = type(exc).__name__.lower()
    if status == 429 or "toomanyrequests" in name or "flood" in name:
        return "rate", _header_retry_after(exc) or 1.0
    if status is not None:
        return ("transient", 0.0) if status >= 500 else ("fatal", 0.0)
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError)) or \
            any(s in name for s in ("timeout", "timedout", "network", "connect")):
        return "transient", 0.0
    return "fatal", 0.0


class UpstreamGuard:
    def __init__(self, cfg: Config, clock: Callable[[], float] = time.monotonic):
        self.cfg, self._clock = cfg, clock
        self.breaker = CircuitBreaker(cfg.breaker_failures, cfg.breaker_recovery, clock)
        self._global = RateLimiter(cfg.out_global_capacity, cfg.out_global_refill_per_sec, 4, clock)
        self._target = RateLimiter(cfg.out_target_capacity, cfg.out_target_refill_per_sec, cfg.max_keys, clock)
        self._pause_until = 0.0
        self._plock = threading.Lock()
        self._asem: Optional[asyncio.Semaphore] = None
        self._tsem = threading.BoundedSemaphore(cfg.max_concurrency)

    # ---- helpers ----
    def _pause(self, seconds: float) -> None:
        with self._plock:
            self._pause_until = max(self._pause_until, self._clock() + seconds)

    def _pre_delay(self, target: Optional[Any]) -> float:
        d = max(0.0, self._pause_until - self._clock())
        d = max(d, self._global.reserve("out"))
        if target is not None:
            d = max(d, self._target.reserve(str(target)))
        return d

    def _backoff(self, attempt: int) -> float:
        cap = min(self.cfg.backoff_max, self.cfg.backoff_base * 2 ** (attempt - 1))
        return cap * random.uniform(0.5, 1.0)

    # ---- async ----
    async def call(self, fn: Callable, *args: Any, target: Optional[Any] = None,
                   retries: Optional[int] = None, **kwargs: Any) -> Any:
        retries = self.cfg.max_retries if retries is None else retries
        if self._asem is None:
            self._asem = asyncio.Semaphore(self.cfg.max_concurrency)
        attempt = 0
        while True:
            ok, wait = self.breaker.allow()
            if not ok:
                raise CircuitOpen(wait)
            delay = self._pre_delay(target)
            if delay > 0:
                await asyncio.sleep(delay)
            try:
                async with self._asem:
                    res = fn(*args, **kwargs)
                    if inspect.isawaitable(res):
                        res = await res
            except asyncio.CancelledError:
                self.breaker.neutral()
                raise
            except Exception as exc:
                kind, ra = classify(exc)
                if kind == "rate":
                    self.breaker.neutral()
                    self._pause(ra)
                    if ra > self.cfg.max_retry_after or attempt >= retries:
                        raise
                    attempt += 1
                    continue
                if kind == "transient":
                    self.breaker.failure()
                    if attempt >= retries:
                        raise
                    attempt += 1
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                self.breaker.neutral()
                raise
            else:
                self.breaker.success()
                return res

    # ---- sync (threads) ----
    def call_sync(self, fn: Callable, *args: Any, target: Optional[Any] = None,
                  retries: Optional[int] = None, **kwargs: Any) -> Any:
        retries = self.cfg.max_retries if retries is None else retries
        attempt = 0
        while True:
            ok, wait = self.breaker.allow()
            if not ok:
                raise CircuitOpen(wait)
            delay = self._pre_delay(target)
            if delay > 0:
                time.sleep(delay)
            try:
                with self._tsem:
                    res = fn(*args, **kwargs)
            except Exception as exc:
                kind, ra = classify(exc)
                if kind == "rate":
                    self.breaker.neutral()
                    self._pause(ra)
                    if ra > self.cfg.max_retry_after or attempt >= retries:
                        raise
                    attempt += 1
                    continue
                if kind == "transient":
                    self.breaker.failure()
                    if attempt >= retries:
                        raise
                    attempt += 1
                    time.sleep(self._backoff(attempt))
                    continue
                self.breaker.neutral()
                raise
            else:
                self.breaker.success()
                return res
