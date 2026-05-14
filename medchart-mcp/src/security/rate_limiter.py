"""
Per-user sliding-window rate limiter.

Threat model: an attacker who has compromised a doctor's session uses the
query tool to exfiltrate data row by row. Rate limiting bounds how much they
can pull before the spike is detected by the audit log.

This is in-memory only. A production deployment would use Redis with TTL
buckets, or an API gateway feature.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque


class RateLimitExceeded(Exception):
    """Raised when a user exceeds their per-window quota."""


class RateLimiter:
    def __init__(self, max_calls: int, window_seconds: float) -> None:
        if max_calls <= 0 or window_seconds <= 0:
            raise ValueError("max_calls and window_seconds must be positive")
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._calls: dict[str, deque[float]] = defaultdict(deque)

    def check(self, user_id: str) -> None:
        """Record a call from user_id. Raises RateLimitExceeded if over quota.

        Sliding-window approach: drop timestamps older than the window, then
        compare remaining count to the cap.
        """
        now = time.monotonic()
        bucket = self._calls[user_id]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_calls:
            raise RateLimitExceeded(
                f"rate limit exceeded: {self.max_calls} calls per {self.window_seconds:g}s"
            )
        bucket.append(now)

    def reset(self, user_id: str | None = None) -> None:
        """Clear state for one user (or all). Used between demo scenarios and tests."""
        if user_id is None:
            self._calls.clear()
        else:
            self._calls.pop(user_id, None)


# Module-level default for query_patient_db: 30 calls / minute.
QUERY_LIMITER = RateLimiter(max_calls=30, window_seconds=60.0)
