"""Append-only audit log writer backed by SQLAlchemy (SQLite or Postgres)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import Column, Engine, Integer, MetaData, String, Table, Text, insert, select
from sqlalchemy.exc import IntegrityError

from mcp_shield.audit.chain import GENESIS_HASH, canonical_json, compute_hash
from mcp_shield.dlp.redact import redact_json

metadata = MetaData()

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=False),
    Column("ts", String(40), nullable=False),
    Column("tenant", String(128), nullable=False),
    Column("agent_id", String(256), nullable=False),
    Column("session_id", String(256), nullable=False),
    Column("server", String(128), nullable=False),
    Column("tool", String(256), nullable=False),
    Column("decision", String(32), nullable=False),
    Column("reason_codes", Text, nullable=False),
    Column("detection", Text, nullable=False),
    Column("args_hash", String(64), nullable=False),
    Column("args_redacted", Text, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("hash", String(64), nullable=False),
)

_MAX_ATTEMPTS = 20
_MAX_SNAPSHOT_CHARS = 8192


class AuditEntry(BaseModel):
    """One decision to record. Arguments are hashed raw and stored only in redacted form."""

    tenant: str = "-"
    agent_id: str = "-"
    session_id: str = "-"
    server: str = "-"
    tool: str = "-"
    decision: str
    reason_codes: list[str] = Field(default_factory=list)
    detection: dict[str, Any] = Field(default_factory=dict)
    arguments: Any = None


def _snapshot(arguments: Any) -> str:
    text = canonical_json(redact_json(arguments))
    if len(text) > _MAX_SNAPSHOT_CHARS:
        return canonical_json({"truncated": True, "preview": text[:_MAX_SNAPSHOT_CHARS]})
    return text


class AuditWriter:
    """Serializes appends; the primary key on `id` makes a forked chain impossible across processes."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._lock = threading.Lock()
        metadata.create_all(engine, tables=[audit_log])

    def append(self, entry: AuditEntry) -> int:
        """Append a record and return its id."""
        import hashlib

        args_hash = hashlib.sha256(canonical_json(entry.arguments).encode("utf-8")).hexdigest()
        fields: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "tenant": entry.tenant,
            "agent_id": entry.agent_id,
            "session_id": entry.session_id,
            "server": entry.server,
            "tool": entry.tool,
            "decision": entry.decision,
            "reason_codes": canonical_json(entry.reason_codes),
            "detection": canonical_json(entry.detection),
            "args_hash": args_hash,
            "args_redacted": _snapshot(entry.arguments),
        }
        with self._lock:
            for _ in range(_MAX_ATTEMPTS):
                try:
                    with self._engine.begin() as conn:
                        last = conn.execute(
                            select(audit_log.c.id, audit_log.c.hash).order_by(audit_log.c.id.desc()).limit(1)
                        ).first()
                        new_id = 1 if last is None else int(last.id) + 1
                        prev = GENESIS_HASH if last is None else str(last.hash)
                        record = {"id": new_id, **fields}
                        conn.execute(
                            insert(audit_log).values(**record, prev_hash=prev, hash=compute_hash(prev, record))
                        )
                    return new_id
                except IntegrityError:
                    continue
        raise RuntimeError("audit append failed: could not obtain a chain position")

    def head(self) -> tuple[int, str]:
        """Return (last id, last hash); anchor this externally to detect tail truncation."""
        with self._engine.connect() as conn:
            row = conn.execute(
                select(audit_log.c.id, audit_log.c.hash).order_by(audit_log.c.id.desc()).limit(1)
            ).first()
        return (0, GENESIS_HASH) if row is None else (int(row.id), str(row.hash))

    def recent(self, limit: int = 50, decision: str | None = None, agent_id: str | None = None) -> list[dict[str, Any]]:
        """Newest-first records for display."""
        stmt = select(audit_log).order_by(audit_log.c.id.desc()).limit(limit)
        if decision:
            stmt = stmt.where(audit_log.c.decision == decision)
        if agent_id:
            stmt = stmt.where(audit_log.c.agent_id == agent_id)
        with self._engine.connect() as conn:
            return [dict(r._mapping) for r in conn.execute(stmt)]
