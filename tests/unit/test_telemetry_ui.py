"""Unit tests for OpenTelemetry metrics/tracing and admin UI routes."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from mcp_shield.config import GatewayConfig, TelemetryConfig
from mcp_shield.main import create_app
from mcp_shield.telemetry.metrics import MetricsRegistry
from mcp_shield.telemetry.otel import build_tracer, start_span


def test_metrics_registry_and_otel_tracer() -> None:
    reg = MetricsRegistry()
    reg.record_request("allow", "crm.search", 0.012)
    reg.record_request("deny", "email.send_email", 0.004)
    reg.record_detection(1, "prompt_injection")
    reg.inc_judge()
    reg.inc_taint_block()
    reg.inc_rug_pull()
    reg.set_approvals_pending(3)

    text = reg.render_prometheus()
    assert 'mcp_requests_total{decision="allow",tool="crm.search"} 1' in text
    assert 'detections_total{tier="1",label="prompt_injection"} 1' in text
    assert "judge_calls_total 1" in text
    assert "taint_blocks_total 1" in text
    assert "rug_pulls_total 1" in text
    assert "approvals_pending 3" in text

    tracer = build_tracer(TelemetryConfig(enabled=False))
    with start_span(tracer, "test.span", server="crm", count=1):
        pass


def test_admin_ui_pages_and_csrf(tmp_path: Path) -> None:
    agents_file = tmp_path / "agents.yaml"
    agents_file.write_text(
        "agents:\n  analyst:\n    servers:\n      crm:\n        tools:\n          search_customers: {}\n",
        encoding="utf-8",
    )
    labels_file = tmp_path / "labels.yaml"
    labels_file.write_text("tools: {}\n", encoding="utf-8")

    cfg = GatewayConfig(
        database_url=f"sqlite:///{tmp_path / 'ui.db'}",
        agents_file=str(agents_file),
        tool_labels_file=str(labels_file),
    )
    app = create_app(cfg)
    client = TestClient(app)

    for path in ("/", "/events", "/tools", "/approvals", "/policies", "/sessions", "/sessions/analyst", "/metrics"):
        resp = client.get(path)
        assert resp.status_code == 200, (path, resp.text)

    gw = app.state.gateway
    req = gw.approvals.request_approval(
        agent_id="analyst",
        tenant="default",
        session_id="s1",
        server="crm",
        tool="delete_customer",
        arguments={"id": "<script>alert(1)</script>"},
        reason_codes=["DESTRUCTIVE_REQUIRES_APPROVAL"],
        taint_labels=[],
    )

    # XSS escaping on /approvals
    page = client.get("/approvals")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text

    # CSRF missing -> 403
    bad = client.post(
        f"/ui/approvals/{req.id}/decision",
        data={"decision": "approve", "csrf_token": "wrong"},
        follow_redirects=False,
    )
    assert bad.status_code == 403

    # CSRF valid -> 303 redirect and approved
    csrf = page.cookies.get("mcp_shield_csrf")
    assert csrf
    ok = client.post(
        f"/ui/approvals/{req.id}/decision",
        data={"decision": "approve", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert ok.status_code == 303
    updated = gw.approvals.get(req.id)
    assert updated is not None and updated.status == "approved"
