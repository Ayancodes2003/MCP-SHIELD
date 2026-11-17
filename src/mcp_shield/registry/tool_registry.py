"""Tool registry: pinning, diffing and rug-pull detection."""

from __future__ import annotations

import difflib
import json
import threading
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Boolean, Column, Engine, Float, MetaData, String, Table, Text, insert, select, update

from mcp_shield.audit.chain import canonical_json
from mcp_shield.registry.models import PinStatus, RegistryEvent, RiskInfo, ToolPin, tool_hash

metadata = MetaData()

tool_pins = Table(
    "tool_pins",
    metadata,
    Column("server", String(128), primary_key=True),
    Column("tool", String(256), primary_key=True),
    Column("status", String(16), nullable=False),
    Column("approved_hash", String(64)),
    Column("observed_hash", String(64), nullable=False),
    Column("def_approved", Text),
    Column("def_observed", Text, nullable=False),
    Column("diff", Text, nullable=False),
    Column("rug_pull", Boolean, nullable=False),
    Column("risk_score", Float, nullable=False),
    Column("risk_labels", Text, nullable=False),
    Column("risk_evidence", Text, nullable=False),
    Column("first_seen", String(40), nullable=False),
    Column("updated_at", String(40), nullable=False),
    Column("approved_by", String(256)),
)


class RegistryError(Exception):
    """Invalid registry operation (unknown pin, risky approval without force)."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _definition(tool_def: dict[str, Any]) -> dict[str, Any]:
    return {k: tool_def.get(k) for k in ("name", "description", "inputSchema", "annotations")}


def _render(t: dict[str, Any]) -> list[str]:
    desc = str(t.get("description") or "").splitlines()
    schema = json.dumps(t.get("inputSchema"), indent=2, sort_keys=True).splitlines()
    ann = json.dumps(t.get("annotations"), indent=2, sort_keys=True).splitlines()
    return ["# description", *desc, "# inputSchema", *schema, "# annotations", *ann]


def make_diff(old: dict[str, Any] | None, new: dict[str, Any]) -> str:
    """Readable unified diff between two tool definitions (empty old = first sight)."""
    return "\n".join(difflib.unified_diff(_render(old or {}), _render(new), "approved", "observed", lineterm=""))


def _row_to_pin(row: Any) -> ToolPin:
    observed = json.loads(row.def_observed)
    approved = json.loads(row.def_approved) if row.def_approved else None
    return ToolPin(
        server=row.server,
        tool=row.tool,
        status=row.status,
        approved_hash=row.approved_hash,
        observed_hash=row.observed_hash,
        description_approved=(approved or {}).get("description") if approved else None,
        description_observed=str(observed.get("description") or ""),
        diff=row.diff,
        rug_pull=bool(row.rug_pull),
        risk=RiskInfo(score=row.risk_score, labels=json.loads(row.risk_labels), evidence=json.loads(row.risk_evidence)),
        first_seen=row.first_seen,
        updated_at=row.updated_at,
        approved_by=row.approved_by,
    )


class ToolRegistry:
    """Persistent pins. New or changed tools are `pending` until a human approves them."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._lock = threading.Lock()
        metadata.create_all(engine, tables=[tool_pins])

    def get(self, server: str, tool: str) -> ToolPin | None:
        with self._engine.connect() as conn:
            row = conn.execute(select(tool_pins).where(tool_pins.c.server == server, tool_pins.c.tool == tool)).first()
        return _row_to_pin(row) if row else None

    def list(self, server: str | None = None, status: PinStatus | None = None) -> list[ToolPin]:
        stmt = select(tool_pins).order_by(tool_pins.c.server, tool_pins.c.tool)
        if server:
            stmt = stmt.where(tool_pins.c.server == server)
        if status:
            stmt = stmt.where(tool_pins.c.status == status)
        with self._engine.connect() as conn:
            return [_row_to_pin(r) for r in conn.execute(stmt)]

    def observe(self, server: str, tool_def: dict[str, Any], risk: RiskInfo) -> tuple[ToolPin, RegistryEvent | None]:
        """Record the live definition of a tool; returns the pin and any event to audit."""
        name = str(tool_def["name"])
        new_hash = tool_hash(tool_def)
        definition = canonical_json(_definition(tool_def))
        now = _now()
        risk_cols = {
            "risk_score": risk.score,
            "risk_labels": canonical_json(risk.labels),
            "risk_evidence": canonical_json(risk.evidence),
        }
        event: RegistryEvent | None = None
        with self._lock, self._engine.begin() as conn:
            where = (tool_pins.c.server == server, tool_pins.c.tool == name)
            row = conn.execute(select(tool_pins).where(*where)).first()
            if row is None:
                conn.execute(
                    insert(tool_pins).values(
                        server=server,
                        tool=name,
                        status="pending",
                        approved_hash=None,
                        observed_hash=new_hash,
                        def_approved=None,
                        def_observed=definition,
                        diff=make_diff(None, tool_def),
                        rug_pull=False,
                        first_seen=now,
                        updated_at=now,
                        approved_by=None,
                        **risk_cols,
                    )
                )
                event = RegistryEvent(kind="NEW_TOOL", server=server, tool=name)
            elif row.observed_hash != new_hash:
                approved_def = json.loads(row.def_approved) if row.def_approved else None
                diff = make_diff(approved_def, tool_def)
                status, rug = row.status, bool(row.rug_pull)
                if row.status == "approved" and row.approved_hash != new_hash:
                    status, rug = "pending", True
                    event = RegistryEvent(kind="RUG_PULL_SUSPECTED", server=server, tool=name, diff=diff)
                conn.execute(
                    update(tool_pins)
                    .where(*where)
                    .values(
                        status=status,
                        observed_hash=new_hash,
                        def_observed=definition,
                        diff=diff,
                        rug_pull=rug,
                        updated_at=now,
                        **risk_cols,
                    )
                )
            current = conn.execute(select(tool_pins).where(*where)).one()
        return _row_to_pin(current), event

    def approve(self, server: str, tool: str, by: str, force: bool = False, block_threshold: float = 0.9) -> ToolPin:
        """Approve the currently observed definition."""
        pin = self.get(server, tool)
        if pin is None:
            raise RegistryError(f"no such tool: {server}.{tool}")
        if pin.status == "revoked" and not force:
            raise RegistryError("tool is revoked; use force to re-approve")
        if pin.risk.score >= block_threshold and not force:
            raise RegistryError(f"tool flagged by detection (score {pin.risk.score:.2f}); review and use force")
        with self._lock, self._engine.begin() as conn:
            where = (tool_pins.c.server == server, tool_pins.c.tool == tool)
            observed = conn.execute(select(tool_pins.c.def_observed).where(*where)).scalar_one()
            conn.execute(
                update(tool_pins)
                .where(*where)
                .values(
                    status="approved",
                    approved_hash=pin.observed_hash,
                    def_approved=observed,
                    rug_pull=False,
                    approved_by=by,
                    updated_at=_now(),
                )
            )
        result = self.get(server, tool)
        assert result is not None
        return result

    def revoke(self, server: str, tool: str, by: str) -> ToolPin:
        """Revoke a tool; it stays invisible until force-approved."""
        if self.get(server, tool) is None:
            raise RegistryError(f"no such tool: {server}.{tool}")
        with self._lock, self._engine.begin() as conn:
            conn.execute(
                update(tool_pins)
                .where(tool_pins.c.server == server, tool_pins.c.tool == tool)
                .values(status="revoked", approved_by=by, updated_at=_now())
            )
        result = self.get(server, tool)
        assert result is not None
        return result
