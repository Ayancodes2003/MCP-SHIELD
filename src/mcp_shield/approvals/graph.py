"""Approval workflow state machine: assess_risk -> build_context -> interrupt -> apply_decision -> finalize.

Uses LangGraph with Postgres/memory checkpointer when `langgraph` is installed, and falls back
to a deterministic built-in state runner in lite mode so zero extra runtime dependencies are needed.
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from mcp_shield.dlp.redact import redact_json


class ApprovalWorkflowState(TypedDict, total=False):
    agent_id: str
    tenant: str
    server: str
    tool: str
    arguments: dict[str, Any]
    reason_codes: list[str]
    taint_labels: list[str]
    recent_calls: list[dict[str, Any]]
    risk_level: Literal["medium", "high", "critical"]
    summary: dict[str, Any]
    decision: Literal["approve", "deny"] | None
    actor: str | None
    decision_reason: str | None
    edited_arguments: dict[str, Any] | None
    final_status: Literal["pending", "approved", "denied"]


def assess_risk(state: ApprovalWorkflowState) -> ApprovalWorkflowState:
    """Classify risk level from reason codes and session taint."""
    codes = set(state.get("reason_codes", []))
    taint = set(state.get("taint_labels", []))
    if "TAINT_EGRESS_BLOCKED" in codes or ("private_data" in taint and "untrusted_content" in taint):
        level: Literal["medium", "high", "critical"] = "critical"
    elif "DESTRUCTIVE_REQUIRES_APPROVAL" in codes or "DETECTION_WARN" in codes:
        level = "high"
    else:
        level = "medium"
    return {**state, "risk_level": level}


def build_context(state: ApprovalWorkflowState) -> ApprovalWorkflowState:
    """Build a human-readable review context with redacted arguments and recent session history."""
    redacted_args = redact_json(state.get("arguments", {}))
    summary = {
        "who": {"agent_id": state.get("agent_id", "-"), "tenant": state.get("tenant", "-")},
        "what": {"server": state.get("server", "-"), "tool": state.get("tool", "-")},
        "arguments": redacted_args,
        "why_flagged": list(state.get("reason_codes", [])),
        "risk_level": state.get("risk_level", "medium"),
        "taint_labels": list(state.get("taint_labels", [])),
        "recent_calls": list(state.get("recent_calls", []))[-5:],
    }
    return {**state, "summary": summary, "final_status": "pending"}


def apply_decision(state: ApprovalWorkflowState) -> ApprovalWorkflowState:
    """Transition workflow state after human interrupt resolves."""
    decision = state.get("decision")
    if decision == "approve":
        return {**state, "final_status": "approved"}
    return {**state, "final_status": "denied"}


def run_prepare_workflow(initial: ApprovalWorkflowState) -> ApprovalWorkflowState:
    """Execute assess_risk -> build_context (up to the interrupt point)."""
    try:
        from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

        graph = StateGraph(ApprovalWorkflowState)
        graph.add_node("assess_risk", assess_risk)
        graph.add_node("build_context", build_context)
        graph.add_edge(START, "assess_risk")
        graph.add_edge("assess_risk", "build_context")
        graph.add_edge("build_context", END)
        compiled = graph.compile()
        result: ApprovalWorkflowState = compiled.invoke(initial)
        return result
    except ImportError:
        return build_context(assess_risk(initial))
