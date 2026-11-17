"""Detection data types."""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

ContentKind = Literal["tool_description", "tool_output", "tool_arguments"]


class DetectionContext(BaseModel):
    """What is being scanned and where it came from."""

    model_config = ConfigDict(frozen=True)

    kind: ContentKind
    server: str | None = None
    tool: str | None = None
    # Tool names from other servers, used to spot shadowing in descriptions.
    known_tools: frozenset[str] = frozenset()


class Finding(BaseModel):
    """Result of one detector over one text: score 0-1 with a label and evidence."""

    score: float = Field(ge=0.0, le=1.0)
    label: str
    tier: int
    evidence: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0


class DetectionResult(BaseModel):
    """Combined cascade outcome, exposed to the policy engine and audit log."""

    max_score: float = 0.0
    labels: list[str] = Field(default_factory=list)
    tiers_fired: list[int] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    tier_latency_ms: dict[int, float] = Field(default_factory=dict)
    cache_hit: bool = False
    judge_called: bool = False
    # "fail_closed" / "fail_open" when a detector errored; always logged and audited.
    fail_decision: str | None = None
    error: str | None = None

    def summary(self) -> dict[str, object]:
        """Compact form for audit records."""
        return {
            "max_score": round(self.max_score, 3),
            "labels": self.labels,
            "tiers_fired": self.tiers_fired,
            "tier_latency_ms": {str(k): round(v, 3) for k, v in self.tier_latency_ms.items()},
            "judge_called": self.judge_called,
            "cache_hit": self.cache_hit,
            "fail_decision": self.fail_decision,
        }


class Detector(Protocol):
    """Synchronous detector (Tier 1 rules, Tier 2 classifier)."""

    def analyze(self, text: str, context: DetectionContext) -> Finding: ...


class Judge(Protocol):
    """Asynchronous Tier 3 detector (LLM judge)."""

    async def analyze(self, text: str, context: DetectionContext) -> Finding: ...
