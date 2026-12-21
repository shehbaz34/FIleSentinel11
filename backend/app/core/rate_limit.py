"""Minimal in-memory sliding-window rate limiter (per client IP).

Adequate for a single-process localhost deployment. A public deployment
should use a shared store (e.g. Redis) behind a reverse proxy.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from ..config import get_settings


class RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait a minute and try again.",
                )
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter(get_settings().rate_limit_per_minute)


def rate_limited(request: Request) -> None:
    """FastAPI dependency for expensive endpoints."""
    client = request.client.host if request.client else "unknown"
    limiter.check(client)
