"""Policy decision types and the engine interface."""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

Verdict = Literal["allow", "deny", "require_approval"]


class Reason(BaseModel):
    """A stable reason code plus a human-readable message."""

    code: str
    message: str = ""


class PolicyDecision(BaseModel):
    decision: Verdict
    reasons: list[Reason] = Field(default_factory=list)

    @property
    def codes(self) -> list[str]:
        return [r.code for r in self.reasons]


class PolicyError(Exception):
    """The policy backend failed; callers fail closed."""


class PolicyEngine(Protocol):
    """Evaluates an OPA-style input document against the compiled agent data."""

    async def evaluate(self, policy_input: dict[str, Any]) -> PolicyDecision: ...
