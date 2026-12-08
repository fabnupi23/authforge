"""In-memory sliding-window rate limiter for login attempts.

Scope: a single process. For several replicas the same interface can be backed
by Redis (documented as a future improvement).
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

from authforge.core.errors import RateLimitedError


class SlidingWindowRateLimiter:
    def __init__(
        self,
        max_attempts: int,
        window_seconds: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= self.window_seconds:
            hits.popleft()
        return hits

    def check(self, key: str) -> None:
        """Raise :class:`RateLimitedError` if ``key`` exhausted its budget."""
        with self._lock:
            now = self._clock()
            hits = self._prune(key, now)
            if len(hits) >= self.max_attempts:
                retry_after = max(1, math.ceil(self.window_seconds - (now - hits[0])))
                raise RateLimitedError("Too many attempts. Try again later.", retry_after)

    def hit(self, key: str) -> None:
        """Record a failed attempt."""
        with self._lock:
            now = self._clock()
            self._prune(key, now).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
