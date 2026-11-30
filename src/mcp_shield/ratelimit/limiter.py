"""Token-bucket rate limiting per (agent, tool) and (agent, server)."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from mcp_shield.config import RateLimitConfig

_MAX_BUCKETS = 50_000
_MAX_RETRY_S = 3600.0

_LUA_TOKEN_BUCKET = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local burst = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local data = redis.call('HMGET', key, 'tokens', 'stamp')
local tokens = tonumber(data[1])
local stamp = tonumber(data[2])
if tokens == nil then
    tokens = burst
    stamp = now
else
    tokens = math.min(burst, tokens + math.max(0, now - stamp) * rate)
    stamp = now
end
local wait = 0.0
if tokens >= 1.0 then
    tokens = tokens - 1.0
else
    if rate > 0 then
        wait = (1.0 - tokens) / rate
    else
        wait = 3600.0
    end
end
redis.call('HMSET', key, 'tokens', tokens, 'stamp', stamp)
redis.call('EXPIRE', key, ttl)
return tostring(wait)
"""


class RedisClientProtocol(Protocol):
    """Minimal subset of `redis.Redis` used by the rate limiter."""

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any: ...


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


class RedisRateLimiter:
    """Redis-backed token-bucket rate limiter using an atomic Lua script."""

    def __init__(
        self,
        cfg: RateLimitConfig,
        client: RedisClientProtocol,
        *,
        prefix: str = "mcp_shield:rl:",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._cfg = cfg
        self._client = client
        self._prefix = prefix
        self._clock = clock

    def _take(self, key: str, rate: float, burst: int) -> float:
        ttl = max(60, int(math.ceil(burst / rate)) * 2) if rate > 0 else 3600
        raw = self._client.eval(_LUA_TOKEN_BUCKET, 1, self._prefix + key, self._clock(), rate, burst, ttl)
        return float(raw)

    def check(self, agent_id: str, server: str, tool: str) -> RateDecision:
        """Consume one token from tool and server buckets in Redis."""
        if not self._cfg.enabled:
            return RateDecision(True)
        t, s = self._cfg.per_tool, self._cfg.per_server
        wait_tool = self._take(f"{agent_id}:tool:{server}.{tool}", t.rate_per_s, t.burst)
        wait_server = self._take(f"{agent_id}:server:{server}", s.rate_per_s, s.burst)
        if wait_tool > 0 or wait_server > 0:
            scope = "tool" if wait_tool >= wait_server else "server"
            wait = min(max(wait_tool, wait_server), _MAX_RETRY_S)
            return RateDecision(False, math.ceil(wait * 1000) / 1000, scope)
        return RateDecision(True)


def build_rate_limiter(cfg: RateLimitConfig, redis_url: str = "") -> RateLimiter | RedisRateLimiter:
    """Build RedisRateLimiter when `redis_url` is set, else in-memory RateLimiter."""
    if not redis_url:
        return RateLimiter(cfg)
    try:
        import redis  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Redis backend requires the 'redis' extra: pip install 'mcp-shield[redis]'") from exc
    client = redis.Redis.from_url(redis_url, decode_responses=True)
    return RedisRateLimiter(cfg, client)
