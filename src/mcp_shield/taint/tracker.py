"""Per-session taint state: labels, provenance and call history."""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from mcp_shield.config import TaintConfig
from mcp_shield.taint.labels import TAINT_FROM_LABEL
from mcp_shield.taint.provenance import atoms, overlap, shingles

_MAX_HISTORY = 50
_MAX_SESSIONS = 10_000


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
    """In-memory session store with TTL decay. Taint is bound to the authenticated agent."""

    def __init__(self, cfg: TaintConfig) -> None:
        self._cfg = cfg
        self._sessions: OrderedDict[tuple[str, str], SessionState] = OrderedDict()

    def session(self, agent_id: str, key: str) -> SessionState:
        """Get or create the session; an expired session is reset (taint decay)."""
        ident = (agent_id, key)
        state = self._sessions.get(ident)
        now = time.monotonic()
        if state is not None and self._cfg.ttl_s > 0 and now - state.updated > self._cfg.ttl_s:
            state = None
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
