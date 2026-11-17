"""Authenticated agent identity."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from mcp_shield.policy.agents import AgentsFile


class AgentIdentity(BaseModel):
    """Who is calling: derived from a validated token plus agents.yaml."""

    model_config = ConfigDict(frozen=True)

    agent_id: str
    tenant: str = "default"
    roles: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    allowed_servers: list[str] = Field(default_factory=list)


def build_identity(agent_id: str, token_roles: list[str], agents: AgentsFile) -> AgentIdentity:
    """Merge token claims with the agent's static definition; unknown agents get no servers."""
    spec = agents.agents.get(agent_id)
    if spec is None:
        return AgentIdentity(agent_id=agent_id, roles=sorted(set(token_roles)))
    return AgentIdentity(
        agent_id=agent_id,
        tenant=spec.tenant,
        roles=sorted(set(spec.roles) | set(token_roles)),
        scopes=list(spec.scopes),
        allowed_servers=sorted(spec.servers),
    )
