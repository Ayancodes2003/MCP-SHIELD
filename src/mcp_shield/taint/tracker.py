"""Per-session taint state: labels, provenance and call history."""

from __future__ import annotations

import json
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcp_shield.config import TaintConfig
from mcp_shield.taint.labels import TAINT_FROM_LABEL
from mcp_shield.taint.provenance import atoms, overlap, shingles

_MAX_HISTORY = 50
_MAX_SESSIONS = 10_000


class RedisSessionClient(Protocol):
    """Minimal subset of `redis.Redis` used for session taint persistence."""

    def get(self, name: str) -> Any: ...
    def set(self, name: str, value: str, ex: int | None = None) -> Any: ...
    def delete(self, *names: str) -> Any: ...


@dataclass
class SessionState:
    """Taint for one (agent, session key). Never shared across agents."""

    agent_id: str
    key: str
    labels: set[str] = field(default_factory=set)
    shingles: set[int] = field(default_factory=set)
    atoms: set[int] = field(default_factory=set)
    call_count: int = 0
    history: list[dict[str, Any]] = field(default_factory=list)
    updated: float = field(default_factory=time.monotonic)


class TaintTracker:
    """Session taint store with TTL decay and optional Redis backing. Taint is bound to the authenticated agent."""

    def __init__(self, cfg: TaintConfig, redis_client: RedisSessionClient | None = None) -> None:
        self._cfg = cfg
        self._redis = redis_client
        self._sessions: OrderedDict[tuple[str, str], SessionState] = OrderedDict()

    @staticmethod
    def _redis_key(agent_id: str, key: str) -> str:
        return f"mcp_shield:taint:{agent_id}:{key}"

    def _save_redis(self, state: SessionState) -> None:
        if self._redis is None:
            return
        payload = json.dumps(
            {
                "agent_id": state.agent_id,
                "key": state.key,
                "labels": sorted(state.labels),
                "shingles": sorted(state.shingles),
                "atoms": sorted(state.atoms),
                "call_count": state.call_count,
                "history": state.history,
            }
        )
        ex = self._cfg.ttl_s if self._cfg.ttl_s > 0 else None
        self._redis.set(self._redis_key(state.agent_id, state.key), payload, ex=ex)

    def _load_redis(self, agent_id: str, key: str) -> SessionState | None:
        if self._redis is None:
            return None
        raw = self._redis.get(self._redis_key(agent_id, key))
        if not raw:
            return None
        data = json.loads(raw)
        return SessionState(
            agent_id=data["agent_id"],
            key=data["key"],
            labels=set(data.get("labels", [])),
            shingles=set(data.get("shingles", [])),
            atoms=set(data.get("atoms", [])),
            call_count=int(data.get("call_count", 0)),
            history=list(data.get("history", [])),
        )

    def session(self, agent_id: str, key: str) -> SessionState:
        """Get or create the session; an expired session is reset (taint decay)."""
        ident = (agent_id, key)
        state = self._sessions.get(ident)
        now = time.monotonic()
        if state is not None and self._cfg.ttl_s > 0 and now - state.updated > self._cfg.ttl_s:
            state = None
        if state is None and self._redis is not None:
            state = self._load_redis(agent_id, key)
            if state is not None:
                self._sessions[ident] = state
        if state is None:
            state = SessionState(agent_id=agent_id, key=key)
            self._sessions[ident] = state
            if len(self._sessions) > _MAX_SESSIONS:
                self._sessions.popitem(last=False)
        self._sessions.move_to_end(ident)
        state.updated = now
        return state

    def derived_from_private(self, state: SessionState, text: str) -> bool:
        """Fuzzy check: does `text` reuse content from earlier private tool outputs?"""
        return overlap(text, state.shingles, state.atoms) >= self._cfg.overlap_threshold

    def record_call(
        self, state: SessionState, server: str, tool: str, labels: list[str], output_text: str | None, decision: str
    ) -> None:
        """Update taint labels and provenance after a call and append it to the history."""
        state.call_count += 1
        if decision == "allow":
            for label in labels:
                if label in TAINT_FROM_LABEL:
                    state.labels.add(TAINT_FROM_LABEL[label])
            if "reads_private" in labels and output_text:
                if len(state.shingles) < self._cfg.max_shingles:
                    state.shingles |= shingles(output_text)
                state.atoms |= atoms(output_text)
        state.history.append({"server": server, "tool": tool, "decision": decision, "labels": labels})
        del state.history[:-_MAX_HISTORY]
        self._save_redis(state)

    def reset_agent(self, agent_id: str) -> int:
        """Clear taint sessions for `agent_id` (admin action for independent tasks)."""
        keys = [k for k in self._sessions if k[0] == agent_id]
        for k in keys:
            self._sessions.pop(k, None)
            if self._redis is not None:
                self._redis.delete(self._redis_key(k[0], k[1]))
        return len(keys)

    def active_sessions(self) -> list[SessionState]:
        """Return currently tracked sessions (newest-first)."""
        return list(reversed(self._sessions.values()))


def build_taint_tracker(cfg: TaintConfig, redis_url: str = "") -> TaintTracker:
    """Build a TaintTracker, backed by Redis when `redis_url` is configured."""
    if not redis_url:
        return TaintTracker(cfg)
    try:
        import redis  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Redis backend requires the 'redis' extra: pip install 'mcp-shield[redis]'") from exc
    client = redis.Redis.from_url(redis_url, decode_responses=True)
    return TaintTracker(cfg, redis_client=client)
