"""Approval persistence service (SQLite / Postgres via SQLAlchemy)."""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import Engine, select, update

from mcp_shield.approvals.graph import ApprovalWorkflowState, run_prepare_workflow
from mcp_shield.approvals.models import (
    ApprovalDecisionInput,
    ApprovalRequest,
    ApprovalStatus,
    approvals_table,
    metadata,
)
from mcp_shield.audit.chain import canonical_json
from mcp_shield.config import ApprovalsConfig
from mcp_shield.dlp.redact import redact_json

log = logging.getLogger(__name__)


class ApprovalError(Exception):
    """Raised on invalid approval state transitions or unknown IDs."""


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds")


def _parse_iso(val: str) -> datetime:
    return datetime.fromisoformat(val)


def _row_to_model(row: Any) -> ApprovalRequest:
    m = row._mapping
    return ApprovalRequest(
        id=str(m["id"]),
        created_at=str(m["created_at"]),
        expires_at=str(m["expires_at"]),
        decided_at=str(m["decided_at"]) if m["decided_at"] else None,
        decided_by=str(m["decided_by"]) if m["decided_by"] else None,
        status=m["status"],
        agent_id=str(m["agent_id"]),
        tenant=str(m["tenant"]),
        session_id=str(m["session_id"]),
        server=str(m["server"]),
        tool=str(m["tool"]),
        args_hash=str(m["args_hash"]),
        arguments=json.loads(m["arguments"]),
        edited_arguments=json.loads(m["edited_arguments"]) if m["edited_arguments"] else None,
        reason_codes=json.loads(m["reason_codes"]),
        risk_summary=json.loads(m["risk_summary"]),
        decision_reason=str(m["decision_reason"]) if m["decision_reason"] else None,
        taint_labels=json.loads(m["taint_labels"]),
    )


def arguments_hash(arguments: dict[str, Any]) -> str:
    """Canonical SHA-256 hash of tool arguments for matching retried calls."""
    return hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()


class ApprovalService:
    """Manages pending, approved, denied, expired, and consumed approval requests."""

    def __init__(self, engine: Engine, cfg: ApprovalsConfig | None = None) -> None:
        self._engine = engine
        self._cfg = cfg or ApprovalsConfig()
        metadata.create_all(engine, tables=[approvals_table])

    def expire_stale(self) -> int:
        """Mark any pending requests past `expires_at` as expired."""
        now_str = _iso(_now_utc())
        with self._engine.begin() as conn:
            res = conn.execute(
                update(approvals_table)
                .where(approvals_table.c.status == "pending", approvals_table.c.expires_at <= now_str)
                .values(status="expired", decided_at=now_str, decision_reason="Timed out waiting for approval")
            )
            return int(res.rowcount or 0)

    def get(self, approval_id: str) -> ApprovalRequest | None:
        """Fetch an approval request by id."""
        self.expire_stale()
        with self._engine.connect() as conn:
            row = conn.execute(select(approvals_table).where(approvals_table.c.id == approval_id)).first()
        return _row_to_model(row) if row is not None else None

    def list_requests(self, status: ApprovalStatus | None = None, limit: int = 50) -> list[ApprovalRequest]:
        """List newest-first approval requests, optionally filtered by status."""
        self.expire_stale()
        stmt = select(approvals_table).order_by(approvals_table.c.created_at.desc()).limit(limit)
        if status is not None:
            stmt = stmt.where(approvals_table.c.status == status)
        with self._engine.connect() as conn:
            return [_row_to_model(r) for r in conn.execute(stmt)]

    def pending_count(self) -> int:
        """Return the number of currently pending approval requests."""
        self.expire_stale()
        with self._engine.connect() as conn:
            rows = conn.execute(select(approvals_table.c.id).where(approvals_table.c.status == "pending")).fetchall()
            return len(rows)

    def consume_approved(self, agent_id: str, server: str, tool: str, args_hash: str) -> ApprovalRequest | None:
        """If an approved non-expired request matches (agent, server, tool, args_hash), consume and return it."""
        self.expire_stale()
        now_str = _iso(_now_utc())
        with self._engine.begin() as conn:
            row = conn.execute(
                select(approvals_table)
                .where(
                    approvals_table.c.agent_id == agent_id,
                    approvals_table.c.server == server,
                    approvals_table.c.tool == tool,
                    approvals_table.c.args_hash == args_hash,
                    approvals_table.c.status == "approved",
                    approvals_table.c.expires_at > now_str,
                )
                .order_by(approvals_table.c.created_at.desc())
                .limit(1)
            ).first()
            if row is None:
                return None
            req = _row_to_model(row)
            res = conn.execute(
                update(approvals_table)
                .where(approvals_table.c.id == req.id, approvals_table.c.status == "approved")
                .values(status="consumed")
            )
            if (res.rowcount or 0) == 0:
                return None
            return req.model_copy(update={"status": "consumed"})

    def request_approval(
        self,
        *,
        agent_id: str,
        tenant: str,
        session_id: str,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        reason_codes: list[str],
        taint_labels: list[str],
        recent_calls: list[dict[str, Any]] | None = None,
    ) -> ApprovalRequest:
        """Return an existing pending request for the same call, or create a new one."""
        self.expire_stale()
        args_hash = arguments_hash(arguments)
        now = _now_utc()
        now_str = _iso(now)
        with self._engine.begin() as conn:
            existing = conn.execute(
                select(approvals_table)
                .where(
                    approvals_table.c.agent_id == agent_id,
                    approvals_table.c.server == server,
                    approvals_table.c.tool == tool,
                    approvals_table.c.args_hash == args_hash,
                    approvals_table.c.status == "pending",
                    approvals_table.c.expires_at > now_str,
                )
                .limit(1)
            ).first()
            if existing is not None:
                return _row_to_model(existing)

            wf_state: ApprovalWorkflowState = run_prepare_workflow(
                {
                    "agent_id": agent_id,
                    "tenant": tenant,
                    "server": server,
                    "tool": tool,
                    "arguments": arguments,
                    "reason_codes": reason_codes,
                    "taint_labels": taint_labels,
                    "recent_calls": recent_calls or [],
                }
            )
            approval_id = f"apr_{secrets.token_hex(8)}"
            expires_str = _iso(now + timedelta(seconds=max(1, self._cfg.ttl_s)))
            redacted_args = redact_json(arguments)
            risk_summary = wf_state.get("summary", {})
            conn.execute(
                approvals_table.insert().values(
                    id=approval_id,
                    created_at=now_str,
                    expires_at=expires_str,
                    decided_at=None,
                    decided_by=None,
                    status="pending",
                    agent_id=agent_id,
                    tenant=tenant,
                    session_id=session_id,
                    server=server,
                    tool=tool,
                    args_hash=args_hash,
                    arguments=canonical_json(redacted_args),
                    edited_arguments=None,
                    reason_codes=canonical_json(reason_codes),
                    risk_summary=canonical_json(risk_summary),
                    decision_reason=None,
                    taint_labels=canonical_json(taint_labels),
                )
            )
        req = self.get(approval_id)
        assert req is not None
        self._notify_slack(req)
        return req

    def decide(self, approval_id: str, payload: ApprovalDecisionInput) -> ApprovalRequest:
        """Apply a human approve/deny decision to a pending approval request."""
        self.expire_stale()
        now_str = _iso(_now_utc())
        new_status: ApprovalStatus = "approved" if payload.decision == "approve" else "denied"
        with self._engine.begin() as conn:
            row = conn.execute(select(approvals_table).where(approvals_table.c.id == approval_id)).first()
            if row is None:
                raise ApprovalError(f"Unknown approval id: {approval_id}")
            current = _row_to_model(row)
            if current.status != "pending":
                raise ApprovalError(f"Approval {approval_id} is already '{current.status}'")
            if _parse_iso(current.expires_at) <= _now_utc():
                conn.execute(
                    update(approvals_table)
                    .where(approvals_table.c.id == approval_id)
                    .values(status="expired", decided_at=now_str)
                )
                raise ApprovalError(f"Approval {approval_id} has expired")
            edited_json = (
                canonical_json(payload.edited_arguments)
                if payload.edited_arguments is not None and new_status == "approved"
                else None
            )
            conn.execute(
                update(approvals_table)
                .where(approvals_table.c.id == approval_id, approvals_table.c.status == "pending")
                .values(
                    status=new_status,
                    decided_at=now_str,
                    decided_by=payload.actor,
                    decision_reason=payload.reason or None,
                    edited_arguments=edited_json,
                )
            )
        updated = self.get(approval_id)
        assert updated is not None
        return updated

    def _notify_slack(self, req: ApprovalRequest) -> None:
        url = self._cfg.slack_webhook_url
        if not url:
            return
        text = (
            f"[mcp-shield] Approval required `{req.id}`: agent=`{req.agent_id}` "
            f"tool=`{req.server}.{req.tool}` reasons={req.reason_codes}"
        )
        try:
            httpx.post(url, json={"text": text}, timeout=3.0)
        except Exception as exc:
            log.warning("slack webhook notification failed: %s", exc)
