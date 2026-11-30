"""Approval data models and SQLAlchemy table definition."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import Column, MetaData, String, Table, Text

ApprovalStatus = Literal["pending", "approved", "denied", "expired", "consumed"]

metadata = MetaData()

approvals_table = Table(
    "approvals",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("created_at", String(40), nullable=False),
    Column("expires_at", String(40), nullable=False),
    Column("decided_at", String(40), nullable=True),
    Column("decided_by", String(256), nullable=True),
    Column("status", String(32), nullable=False),
    Column("agent_id", String(256), nullable=False),
    Column("tenant", String(128), nullable=False),
    Column("session_id", String(256), nullable=False),
    Column("server", String(128), nullable=False),
    Column("tool", String(256), nullable=False),
    Column("args_hash", String(64), nullable=False),
    Column("arguments", Text, nullable=False),
    Column("edited_arguments", Text, nullable=True),
    Column("reason_codes", Text, nullable=False),
    Column("risk_summary", Text, nullable=False),
    Column("decision_reason", Text, nullable=True),
    Column("taint_labels", Text, nullable=False),
)


class ApprovalRequest(BaseModel):
    """Persisted approval request for a high-risk tool call."""

    id: str
    created_at: str
    expires_at: str
    decided_at: str | None = None
    decided_by: str | None = None
    status: ApprovalStatus
    agent_id: str
    tenant: str
    session_id: str
    server: str
    tool: str
    args_hash: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    edited_arguments: dict[str, Any] | None = None
    reason_codes: list[str] = Field(default_factory=list)
    risk_summary: dict[str, Any] = Field(default_factory=dict)
    decision_reason: str | None = None
    taint_labels: list[str] = Field(default_factory=list)


class ApprovalDecisionInput(BaseModel):
    """Human decision payload submitted via UI, REST API, or CLI."""

    decision: Literal["approve", "deny"]
    actor: str = "admin"
    reason: str = ""
    edited_arguments: dict[str, Any] | None = None
