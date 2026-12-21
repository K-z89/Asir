"""ASGI middleware: protect any HTTP API (FastAPI, Starlette, Quart...) per client IP."""
from __future__ import annotations

import math
from typing import Callable, Optional

from .guard import Asir


class AsirASGI:
    def __init__(self, app, guard: Asir, key_func: Optional[Callable] = None,
                 trust_proxy_headers: bool = False):
        self.app, self.guard = app, guard
        self.key_func = key_func
        self.trust = trust_proxy_headers  # only enable behind a proxy YOU control

    def _key(self, scope) -> str:
        if self.key_func:
            return str(self.key_func(scope))
        if self.trust:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    # rightmost entry = the address your own proxy actually saw
                    return "ip:" + value.decode("latin-1").split(",")[-1].strip()
        client = scope.get("client")
        return "ip:" + (client[0] if client else "unknown")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        verdict = self.guard.check(self._key(scope))
        if verdict:
            return await self.app(scope, receive, send)
        status = 403 if verdict.reason == "banned" else 429
        body = b'{"error":"' + verdict.reason.encode() + b'"}'
        headers = [(b"content-type", b"application/json"),
                   (b"retry-after", str(max(1, math.ceil(verdict.retry_after))).encode()),
                   (b"content-length", str(len(body)).encode())]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})
