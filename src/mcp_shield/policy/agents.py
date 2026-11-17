"""Agent definitions (agents.yaml): who may use which server/tool, with argument constraints."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ArgRule(_Strict):
    """Constraint on one tool argument. Missing arguments violate `max`/`min`/`required`."""

    max: float | None = None
    min: float | None = None
    email_domains: list[str] | None = None
    path_roots: list[str] | None = None
    enum: list[Any] | None = None
    required: bool = False


class ToolRule(_Strict):
    args: dict[str, ArgRule] = Field(default_factory=dict)
    # When set, any argument not listed here is denied, whatever the tool's own schema declares.
    allowed_args: list[str] | None = None


class ServerAccess(_Strict):
    tools: dict[str, ToolRule] = Field(default_factory=dict)


class AgentSpec(_Strict):
    tenant: str = "default"
    roles: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    servers: dict[str, ServerAccess] = Field(default_factory=dict)


class AgentsFile(_Strict):
    agents: dict[str, AgentSpec] = Field(default_factory=dict)


def load_agents(path: Path) -> AgentsFile:
    """Parse and validate agents.yaml."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return AgentsFile.model_validate(raw)


def to_policy_data(agents: AgentsFile, warn: float, block: float) -> dict[str, Any]:
    """Compile agents into the `data` document consumed by the Rego policies."""
    return {
        "agents": {
            agent_id: {
                "servers": {
                    server: {"tools": {tool: rule.model_dump(exclude_none=True) for tool, rule in access.tools.items()}}
                    for server, access in spec.servers.items()
                }
            }
            for agent_id, spec in agents.agents.items()
        },
        "thresholds": {"warn": warn, "block": block},
    }
