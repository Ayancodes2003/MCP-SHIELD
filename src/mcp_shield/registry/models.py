"""Tool pin models."""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field

from mcp_shield.audit.chain import canonical_json

PinStatus = Literal["pending", "approved", "revoked"]


def tool_hash(tool: dict[str, Any]) -> str:
    """SHA-256 of canonical JSON of the security-relevant tool definition."""
    material = {
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
        "annotations": tool.get("annotations"),
    }
    return hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


class RiskInfo(BaseModel):
    """Detection results for a tool definition, shown to the reviewer."""

    score: float = 0.0
    labels: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class ToolPin(BaseModel):
    """A pinned tool: what was approved versus what the server currently advertises."""

    server: str
    tool: str
    status: PinStatus
    approved_hash: str | None = None
    observed_hash: str
    description_approved: str | None = None
    description_observed: str = ""
    diff: str = ""
    rug_pull: bool = False
    risk: RiskInfo = Field(default_factory=RiskInfo)
    first_seen: str
    updated_at: str
    approved_by: str | None = None

    def callable_with(self, live_hash: str) -> bool:
        """True only if approved and the live definition is exactly the approved one."""
        return self.status == "approved" and self.approved_hash == live_hash


class RegistryEvent(BaseModel):
    """Notable registry transition, written to the audit log by the caller."""

    kind: Literal["NEW_TOOL", "RUG_PULL_SUSPECTED"]
    server: str
    tool: str
    diff: str = ""
