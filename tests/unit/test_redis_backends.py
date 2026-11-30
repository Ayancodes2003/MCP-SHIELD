"""Unit tests for Redis-backed rate limiter, Redis taint persistence, and Postgres URL handling."""

from __future__ import annotations

import time
from typing import Any

from mcp_shield.config import BucketConfig, RateLimitConfig, TaintConfig
from mcp_shield.db import make_engine
from mcp_shield.ratelimit.limiter import RedisRateLimiter
from mcp_shield.taint.tracker import TaintTracker


class _FakeRedis:
    """In-memory stand-in for redis.Redis supporting get/set/delete and token-bucket eval."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.buckets: dict[str, tuple[float, float]] = {}

    def get(self, name: str) -> str | None:
        return self.kv.get(name)

    def set(self, name: str, value: str, ex: int | None = None) -> bool:
        self.kv[name] = value
        return True

    def delete(self, *names: str) -> int:
        removed = 0
        for n in names:
            if n in self.kv:
                del self.kv[n]
                removed += 1
        return removed

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> str:
        key = str(keys_and_args[0])
        now = float(keys_and_args[1])
        rate = float(keys_and_args[2])
        burst = float(keys_and_args[3])
        if key not in self.buckets:
            tokens, stamp = burst, now
        else:
            tokens, stamp = self.buckets[key]
            tokens = min(burst, tokens + max(0.0, now - stamp) * rate)
            stamp = now
        wait = 0.0
        if tokens >= 1.0:
            tokens -= 1.0
        else:
            wait = (1.0 - tokens) / rate if rate > 0 else 3600.0
        self.buckets[key] = (tokens, stamp)
        return str(wait)


def test_redis_rate_limiter_enforces_burst_and_recovers() -> None:
    now = [100.0]
    cfg = RateLimitConfig(
        enabled=True,
        per_tool=BucketConfig(rate_per_s=1.0, burst=2),
        per_server=BucketConfig(rate_per_s=10.0, burst=10),
    )
    rl = RedisRateLimiter(cfg, _FakeRedis(), clock=lambda: now[0])
    assert rl.check("a1", "crm", "search").allowed is True
    assert rl.check("a1", "crm", "search").allowed is True
    blocked = rl.check("a1", "crm", "search")
    assert blocked.allowed is False
    assert blocked.scope == "tool"
    assert blocked.retry_after_s > 0
    now[0] += 1.5
    assert rl.check("a1", "crm", "search").allowed is True


def test_taint_tracker_redis_persistence_and_reset() -> None:
    fake = _FakeRedis()
    cfg = TaintConfig(ttl_s=3600)
    t1 = TaintTracker(cfg, redis_client=fake)
    s1 = t1.session("analyst", "default")
    t1.record_call(s1, "crm", "get_customer", ["reads_private"], "secret customer SSN 123-45-6789", "allow")
    assert "private_data" in s1.labels

    # Fresh tracker instance reads state back from Redis
    t2 = TaintTracker(cfg, redis_client=fake)
    s2 = t2.session("analyst", "default")
    assert "private_data" in s2.labels
    assert s2.call_count == 1
    assert t2.reset_agent("analyst") == 1
    assert t2.session("analyst", "default").labels == set()


def test_make_engine_sqlite_memory() -> None:
    eng = make_engine("sqlite:///:memory:")
    assert eng.url.drivername == "sqlite"
    eng.dispose()
    assert time.monotonic() > 0
