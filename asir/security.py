"""Request authenticity: Telegram webhook secret/IPs, HMAC signing, replay protection."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import threading
import time
from collections import OrderedDict
from typing import Dict, Mapping, Optional, Tuple

# Telegram's documented webhook source ranges.
TELEGRAM_NETWORKS = [ipaddress.ip_network("149.154.160.0/20"), ipaddress.ip_network("91.108.4.0/22")]


def verify_telegram_secret(header_value: Optional[str], expected: str) -> bool:
    """Compare X-Telegram-Bot-Api-Secret-Token in constant time."""
    return bool(header_value) and hmac.compare_digest(header_value.encode(), expected.encode())


def is_telegram_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in TELEGRAM_NETWORKS)


class _Seen:
    def __init__(self, ttl: Optional[float], max_items: int, clock=time.monotonic):
        self.ttl, self.max_items, self._clock = ttl, max_items, clock
        self._d: "OrderedDict[object, float]" = OrderedDict()
        self._lock = threading.Lock()

    def seen(self, item) -> bool:
        """True if already seen (a replay); otherwise remembers it and returns False."""
        with self._lock:
            now = self._clock()
            if self.ttl is not None:
                while self._d and next(iter(self._d.values())) <= now:
                    self._d.popitem(last=False)
            if item in self._d:
                return True
            self._d[item] = now + (self.ttl or 0)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)
            return False


class NonceCache(_Seen):
    def __init__(self, ttl: float = 600.0, max_items: int = 100_000, clock=time.monotonic):
        super().__init__(ttl, max_items, clock)


class UpdateDeduper(_Seen):
    """Drop repeated Telegram update_ids (webhook retries, replays)."""
    def __init__(self, max_items: int = 10_000):
        super().__init__(None, max_items)


def sign(secret: str, body: bytes, ts: Optional[int] = None, nonce: Optional[str] = None) -> Dict[str, str]:
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_hex(8)
    mac = hmac.new(secret.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-Asir-Timestamp": str(ts), "X-Asir-Nonce": nonce, "X-Asir-Signature": mac}


def verify(secret: str, body: bytes, headers: Mapping[str, str], max_skew: float = 300.0,
           nonces: Optional[NonceCache] = None, now: Optional[float] = None) -> Tuple[bool, str]:
    h = {k.lower(): v for k, v in headers.items()}
    try:
        ts, nonce, sig = int(h["x-asir-timestamp"]), h["x-asir-nonce"], h["x-asir-signature"]
    except (KeyError, ValueError):
        return False, "missing_headers"
    if abs((time.time() if now is None else now) - ts) > max_skew:
        return False, "stale"
    expected = hmac.new(secret.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False, "bad_signature"
    if nonces is not None and nonces.seen(nonce):
        return False, "replay"
    return True, "ok"
