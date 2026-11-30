"""Unit tests for the human-in-the-loop approval workflow and persistence."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mcp_shield.approvals.graph import apply_decision, assess_risk, build_context
from mcp_shield.approvals.models import ApprovalDecisionInput
from mcp_shield.approvals.service import ApprovalError, ApprovalService, arguments_hash
from mcp_shield.config import ApprovalsConfig, GatewayConfig
from mcp_shield.db import make_engine
from mcp_shield.main import create_app


def test_approval_survives_restart_and_is_single_use(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'approvals.db'}"
    e1 = make_engine(db_url)
    svc1 = ApprovalService(e1, ApprovalsConfig(ttl_s=300))

    req = svc1.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="crm",
        tool="delete_customer",
        arguments={"customer_id": "c-42"},
        reason_codes=["DESTRUCTIVE_REQUIRES_APPROVAL"],
        taint_labels=["private_data"],
    )
    assert req.status == "pending"
    assert req.risk_summary["risk_level"] == "high"

    # Deduplication for identical pending call
    dup = svc1.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="crm",
        tool="delete_customer",
        arguments={"customer_id": "c-42"},
        reason_codes=["DESTRUCTIVE_REQUIRES_APPROVAL"],
        taint_labels=["private_data"],
    )
    assert dup.id == req.id
    e1.dispose()

    # Simulate gateway restart with a fresh Engine + ApprovalService
    e2 = make_engine(db_url)
    svc2 = ApprovalService(e2, ApprovalsConfig(ttl_s=300))
    loaded = svc2.get(req.id)
    assert loaded is not None and loaded.status == "pending"

    decided = svc2.decide(
        req.id,
        ApprovalDecisionInput(
            decision="approve",
            actor="alice",
            reason="ticket #123",
            edited_arguments={"customer_id": "c-42"},
        ),
    )
    assert decided.status == "approved"
    assert decided.decided_by == "alice"

    h = arguments_hash({"customer_id": "c-42"})
    consumed = svc2.consume_approved("analyst", "crm", "delete_customer", h)
    assert consumed is not None and consumed.status == "consumed"
    assert consumed.edited_arguments == {"customer_id": "c-42"}

    # Single-use: second consume returns None
    assert svc2.consume_approved("analyst", "crm", "delete_customer", h) is None
    e2.dispose()


def test_approval_timeout_and_deny(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'expire.db'}"
    engine = make_engine(db_url)
    svc = ApprovalService(engine, ApprovalsConfig(ttl_s=60))

    req = svc.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="email",
        tool="send_email",
        arguments={"to": "ext@evil.test"},
        reason_codes=["TAINT_EGRESS_BLOCKED"],
        taint_labels=["private_data", "untrusted_content"],
    )
    assert req.risk_summary["risk_level"] == "critical"

    # Deny works and cannot be decided twice
    denied = svc.decide(req.id, ApprovalDecisionInput(decision="deny", actor="bob", reason="exfil"))
    assert denied.status == "denied"
    with pytest.raises(ApprovalError, match="already 'denied'"):
        svc.decide(req.id, ApprovalDecisionInput(decision="approve", actor="bob"))

    # Force expiry on a new request
    req2 = svc.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="crm",
        tool="delete_customer",
        arguments={"customer_id": "c-99"},
        reason_codes=["DESTRUCTIVE_REQUIRES_APPROVAL"],
        taint_labels=[],
    )
    from sqlalchemy import update

    from mcp_shield.approvals.models import approvals_table

    past = (datetime.now(UTC) - timedelta(seconds=10)).isoformat(timespec="milliseconds")
    with engine.begin() as conn:
        conn.execute(update(approvals_table).where(approvals_table.c.id == req2.id).values(expires_at=past))

    expired = svc.get(req2.id)
    assert expired is not None and expired.status == "expired"
    with pytest.raises(ApprovalError, match="expired"):
        svc.decide(req2.id, ApprovalDecisionInput(decision="approve", actor="alice"))
    engine.dispose()


def test_graph_helpers_and_api_routes(tmp_path: Path) -> None:
    state = assess_risk({"reason_codes": ["DETECTION_WARN"], "taint_labels": []})
    ctx = build_context(
        {**state, "agent_id": "a1", "server": "crm", "tool": "t1", "arguments": {"api_key": "AKIA1234567890ABCDEF"}}
    )
    assert ctx["summary"]["risk_level"] == "high"
    assert apply_decision({**ctx, "decision": "approve"})["final_status"] == "approved"
    assert apply_decision({**ctx, "decision": "deny"})["final_status"] == "denied"

    agents_file = tmp_path / "agents.yaml"
    agents_file.write_text(
        "agents:\n  analyst:\n    servers:\n      crm:\n        tools:\n          search_customers: {}\n",
        encoding="utf-8",
    )
    labels_file = tmp_path / "labels.yaml"
    labels_file.write_text("tools: {}\n", encoding="utf-8")

    cfg = GatewayConfig(
        database_url=f"sqlite:///{tmp_path / 'api.db'}",
        agents_file=str(agents_file),
        tool_labels_file=str(labels_file),
    )
    app = create_app(cfg)
    client = TestClient(app)
    gw = app.state.gateway
    req = gw.approvals.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="crm",
        tool="delete_customer",
        arguments={"id": "1"},
        reason_codes=["DESTRUCTIVE_REQUIRES_APPROVAL"],
        taint_labels=[],
    )
    assert len(client.get("/api/approvals?status=pending").json()) == 1
    assert client.get(f"/api/approvals/{req.id}").status_code == 200
    assert client.get("/api/approvals/apr_missing").status_code == 404
    resp = client.post(f"/api/approvals/{req.id}/decision", json={"decision": "approve", "actor": "secops"})
    assert resp.status_code == 200
    assert resp.json()["status"] == "approved"
