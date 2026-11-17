"""Token-bucket rate limiting per (agent, tool) and (agent, server)."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from mcp_shield.config import RateLimitConfig

_MAX_BUCKETS = 50_000
_MAX_RETRY_S = 3600.0


@dataclass
class RateDecision:
    allowed: bool
    retry_after_s: float = 0.0
    scope: str = ""


class _Bucket:
    __slots__ = ("tokens", "stamp")

    def __init__(self, tokens: float, stamp: float) -> None:
        self.tokens = tokens
        self.stamp = stamp


class RateLimiter:
    """In-memory token buckets. Both buckets must have a token for a call to pass."""

    def __init__(self, cfg: RateLimitConfig, clock: Callable[[], float] = time.monotonic) -> None:
        self._cfg = cfg
        self._clock = clock
        self._buckets: dict[tuple[str, str, str], _Bucket] = {}

    def _take(self, key: tuple[str, str, str], rate: float, burst: int, peek: bool) -> float:
        """Return 0 if a token is available (consumed unless `peek`), else seconds until one is."""
        now = self._clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= _MAX_BUCKETS:
                self._buckets.pop(next(iter(self._buckets)))
            bucket = self._buckets[key] = _Bucket(float(burst), now)
        bucket.tokens = min(float(burst), bucket.tokens + (now - bucket.stamp) * rate)
        bucket.stamp = now
        if bucket.tokens >= 1.0:
            if not peek:
                bucket.tokens -= 1.0
            return 0.0
        return (1.0 - bucket.tokens) / rate if rate > 0 else math.inf

    def check(self, agent_id: str, server: str, tool: str) -> RateDecision:
        """Consume one token from the tool and server buckets, or report the retry delay."""
        if not self._cfg.enabled:
            return RateDecision(True)
        t, s = self._cfg.per_tool, self._cfg.per_server
        tool_key = (agent_id, "tool", f"{server}.{tool}")
        server_key = (agent_id, "server", server)
        wait_tool = self._take(tool_key, t.rate_per_s, t.burst, peek=True)
        wait_server = self._take(server_key, s.rate_per_s, s.burst, peek=True)
        if wait_tool or wait_server:
            scope = "tool" if wait_tool >= wait_server else "server"
            wait = min(max(wait_tool, wait_server), _MAX_RETRY_S)
            return RateDecision(False, math.ceil(wait * 1000) / 1000, scope)
        self._take(tool_key, t.rate_per_s, t.burst, peek=False)
        self._take(server_key, s.rate_per_s, s.burst, peek=False)
        return RateDecision(True)
