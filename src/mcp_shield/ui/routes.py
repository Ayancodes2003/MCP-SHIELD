"""Admin UI routes: overview, audit events, tool pins, approvals, policies, and sessions."""

from __future__ import annotations

import html
import json
import secrets
from typing import Any, Literal

from fastapi import APIRouter, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from mcp_shield.approvals.models import ApprovalDecisionInput
from mcp_shield.approvals.service import ApprovalError
from mcp_shield.proxy.router import Gateway
from mcp_shield.registry.tool_registry import RegistryError

ui_router = APIRouter()

_CSRF_COOKIE = "mcp_shield_csrf"


def _gw(request: Request) -> Gateway:
    gw: Gateway = request.app.state.gateway
    return gw


def _e(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _csrf_token(request: Request) -> str:
    tok = request.cookies.get(_CSRF_COOKIE)
    return tok if tok else secrets.token_urlsafe(24)


def _verify_csrf(request: Request, csrf_token: str) -> None:
    cookie_tok = request.cookies.get(_CSRF_COOKIE)
    if not cookie_tok or not csrf_token or not secrets.compare_digest(cookie_tok, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def _render_page(title: str, body: str, csrf: str, nav_active: str = "") -> HTMLResponse:
    links = [
        ("/", "Overview"),
        ("/events", "Events"),
        ("/tools", "Tools"),
        ("/approvals", "Approvals"),
        ("/policies", "Policies"),
        ("/sessions", "Sessions"),
    ]
    nav_html = " ".join(
        f'<a href="{href}" class="nav-link{" active" if href == nav_active else ""}">{_e(label)}</a>'
        for href, label in links
    )
    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_e(title)} — mcp-shield</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
    header {{
      background: #1e293b; padding: 12px 24px; display: flex;
      align-items: center; gap: 24px; border-bottom: 1px solid #334155;
    }}
    .brand {{ font-weight: 700; color: #38bdf8; text-decoration: none; font-size: 1.1rem; }}
    .nav-link {{ color: #cbd5e1; text-decoration: none; padding: 6px 10px; border-radius: 6px; font-size: 0.92rem; }}
    .nav-link.active, .nav-link:hover {{ background: #334155; color: #fff; }}
    main {{ max-width: 1200px; margin: 24px auto; padding: 0 20px; }}
    .cards {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px; margin-bottom: 24px;
    }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; }}
    .card .num {{ font-size: 1.8rem; font-weight: 700; color: #38bdf8; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{
      padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155;
      font-size: 0.88rem; vertical-align: top;
    }}
    th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }}
    .b-allow, .b-approved {{ background: #064e3b; color: #6ee7b7; }}
    .b-deny, .b-revoked, .b-denied {{ background: #7f1d1d; color: #fca5a5; }}
    .b-pending, .b-require_approval {{ background: #78350f; color: #fcd34d; }}
    pre {{ background: #0f172a; padding: 8px; border-radius: 6px; overflow-x: auto; font-size: 0.8rem; margin: 4px 0; }}
    button {{
      background: #0284c7; color: #fff; border: 0; padding: 6px 12px;
      border-radius: 6px; cursor: pointer; font-size: 0.85rem;
    }}
    button.danger {{ background: #dc2626; }}
    button.ok {{ background: #059669; }}
    input, select, textarea {{
      background: #0f172a; color: #e2e8f0; border: 1px solid #334155;
      border-radius: 6px; padding: 6px 8px;
    }}
    form.inline {{ display: inline-block; margin-right: 6px; }}
  </style>
</head>
<body>
  <header>
    <a class="brand" href="/">mcp-shield</a>
    <nav>{nav_html}</nav>
  </header>
  <main>
    <h1>{_e(title)}</h1>
    {body}
  </main>
</body>
</html>"""
    resp = HTMLResponse(doc)
    resp.set_cookie(_CSRF_COOKIE, csrf, httponly=True, samesite="lax")
    return resp


@ui_router.get("/", response_class=HTMLResponse)
async def ui_overview(request: Request) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    events = gw.audit.recent(limit=200)
    denied = sum(1 for ev in events if ev["decision"] == "deny")
    pins = gw.registry.list()
    pending_pins = sum(1 for p in pins if p.status == "pending")
    pending_approvals = gw.approvals.pending_count()
    sessions = gw.taint.active_sessions()

    body = f"""
    <div class="cards">
      <div class="card"><div>Recent Events</div><div class="num">{len(events)}</div></div>
      <div class="card"><div>Denied Calls</div><div class="num">{denied}</div></div>
      <div class="card"><div>Pending Approvals</div><div class="num">{pending_approvals}</div></div>
      <div class="card"><div>Pinned Tools</div><div class="num">{len(pins)} ({pending_pins} pending)</div></div>
      <div class="card"><div>Active Sessions</div><div class="num">{len(sessions)}</div></div>
    </div>
    <p>Mode: <strong>{_e(gw.cfg.mode)}</strong> | Policy backend: <strong>{_e(gw.cfg.policy.backend)}</strong> |
    <a href="/metrics" style="color:#38bdf8">Prometheus /metrics</a></p>
    """
    return _render_page("Gateway Overview", body, csrf, "/")


@ui_router.get("/events", response_class=HTMLResponse)
async def ui_events(request: Request, decision: str = "", agent_id: str = "") -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    rows = gw.audit.recent(limit=100, decision=decision or None, agent_id=agent_id or None)
    trs = "".join(
        f"<tr><td>{_e(r['id'])}</td><td>{_e(r['ts'])}</td><td>{_e(r['agent_id'])}</td>"
        f"<td>{_e(r['server'])}.{_e(r['tool'])}</td>"
        f"<td><span class='badge b-{_e(r['decision'])}'>{_e(r['decision'])}</span></td>"
        f"<td>{_e(r['reason_codes'])}</td></tr>"
        for r in rows
    )
    body = f"""
    <form method="get" action="/events" style="margin-bottom:16px">
      <input name="agent_id" placeholder="Agent ID" value="{_e(agent_id)}">
      <select name="decision">
        <option value="">All decisions</option>
        <option value="allow" {"selected" if decision == "allow" else ""}>allow</option>
        <option value="deny" {"selected" if decision == "deny" else ""}>deny</option>
        <option value="require_approval" {"selected" if decision == "require_approval" else ""}>
          require_approval
        </option>
      </select>
      <button type="submit">Filter</button>
    </form>
    <table>
      <thead><tr><th>ID</th><th>Time</th><th>Agent</th><th>Tool</th><th>Decision</th><th>Reasons</th></tr></thead>
      <tbody>{trs or "<tr><td colspan='6'>No events yet.</td></tr>"}</tbody>
    </table>
    """
    return _render_page("Audit Events", body, csrf, "/events")


@ui_router.get("/tools", response_class=HTMLResponse)
async def ui_tools(request: Request) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    pins = gw.registry.list()
    trs = ""
    for p in pins:
        diff_html = f"<pre>{_e(p.diff)}</pre>" if p.diff else "-"
        rug = " <span class='badge b-deny'>RUG_PULL</span>" if p.rug_pull else ""
        trs += f"""<tr>
          <td>{_e(p.server)}.{_e(p.tool)}{rug}</td>
          <td><span class="badge b-{_e(p.status)}">{_e(p.status)}</span></td>
          <td>{p.risk.score:.2f}</td>
          <td>{diff_html}</td>
          <td>
            <form class="inline" method="post" action="/ui/tools/{_e(p.server)}/{_e(p.tool)}/approve">
              <input type="hidden" name="csrf_token" value="{_e(csrf)}">
              <button class="ok" type="submit">Approve</button>
            </form>
            <form class="inline" method="post" action="/ui/tools/{_e(p.server)}/{_e(p.tool)}/revoke">
              <input type="hidden" name="csrf_token" value="{_e(csrf)}">
              <button class="danger" type="submit">Revoke</button>
            </form>
          </td>
        </tr>"""
    body = f"""
    <table>
      <thead><tr><th>Tool</th><th>Status</th><th>Risk</th><th>Diff</th><th>Actions</th></tr></thead>
      <tbody>{trs or "<tr><td colspan='5'>No pinned tools yet.</td></tr>"}</tbody>
    </table>
    """
    return _render_page("Tool Registry", body, csrf, "/tools")


@ui_router.post("/ui/tools/{server}/{tool}/approve")
async def ui_tool_approve(request: Request, server: str, tool: str, csrf_token: str = Form(...)) -> Response:
    _verify_csrf(request, csrf_token)
    gw = _gw(request)
    try:
        gw.registry.approve(server, tool, "ui-admin", force=True, block_threshold=gw.cfg.detection.block_threshold)
    except RegistryError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return RedirectResponse("/tools", status_code=303)


@ui_router.post("/ui/tools/{server}/{tool}/revoke")
async def ui_tool_revoke(request: Request, server: str, tool: str, csrf_token: str = Form(...)) -> Response:
    _verify_csrf(request, csrf_token)
    try:
        _gw(request).registry.revoke(server, tool, "ui-admin")
    except RegistryError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return RedirectResponse("/tools", status_code=303)


@ui_router.get("/approvals", response_class=HTMLResponse)
async def ui_approvals(request: Request) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    reqs = gw.approvals.list_requests(limit=50)
    trs = ""
    for r in reqs:
        actions = "-"
        if r.status == "pending":
            actions = f"""
            <form class="inline" method="post" action="/ui/approvals/{_e(r.id)}/decision">
              <input type="hidden" name="csrf_token" value="{_e(csrf)}">
              <input type="hidden" name="decision" value="approve">
              <button class="ok" type="submit">Approve</button>
            </form>
            <form class="inline" method="post" action="/ui/approvals/{_e(r.id)}/decision">
              <input type="hidden" name="csrf_token" value="{_e(csrf)}">
              <input type="hidden" name="decision" value="deny">
              <button class="danger" type="submit">Deny</button>
            </form>"""
        trs += f"""<tr>
          <td>{_e(r.id)}</td>
          <td>{_e(r.agent_id)}</td>
          <td>{_e(r.server)}.{_e(r.tool)}</td>
          <td><span class="badge b-{_e(r.status)}">{_e(r.status)}</span></td>
          <td>{_e(r.reason_codes)}</td>
          <td><pre>{_e(json.dumps(r.arguments, indent=2))}</pre></td>
          <td>{actions}</td>
        </tr>"""
    body = f"""
    <table>
      <thead><tr><th>ID</th><th>Agent</th><th>Tool</th><th>Status</th><th>Reasons</th><th>Arguments</th><th>Actions</th></tr></thead>
      <tbody>{trs or "<tr><td colspan='7'>No approval requests.</td></tr>"}</tbody>
    </table>
    """
    return _render_page("Approvals Queue", body, csrf, "/approvals")


@ui_router.post("/ui/approvals/{approval_id}/decision")
async def ui_approval_decide(
    request: Request,
    approval_id: str,
    decision: str = Form(...),
    csrf_token: str = Form(...),
) -> Response:
    _verify_csrf(request, csrf_token)
    if decision not in ("approve", "deny"):
        raise HTTPException(status_code=400, detail="Invalid decision")
    choice: Literal["approve", "deny"] = "approve" if decision == "approve" else "deny"
    try:
        _gw(request).approvals.decide(
            approval_id,
            ApprovalDecisionInput(decision=choice, actor="ui-admin"),
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return RedirectResponse("/approvals", status_code=303)


@ui_router.get("/policies", response_class=HTMLResponse)
async def ui_policies(request: Request) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    trs = ""
    for agent_id, acfg in gw.agents.agents.items():
        for srv, scfg in acfg.servers.items():
            tools = ", ".join(scfg.tools.keys())
            trs += f"<tr><td>{_e(agent_id)}</td><td>{_e(acfg.tenant)}</td><td>{_e(srv)}</td><td>{_e(tools)}</td></tr>"
    body = f"""
    <table>
      <thead><tr><th>Agent</th><th>Tenant</th><th>Server</th><th>Allowed Tools</th></tr></thead>
      <tbody>{trs or "<tr><td colspan='4'>No agents configured.</td></tr>"}</tbody>
    </table>
    """
    return _render_page("Policies & Agent Matrix", body, csrf, "/policies")


@ui_router.get("/sessions", response_class=HTMLResponse)
async def ui_sessions(request: Request) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    sessions = gw.taint.active_sessions()
    trs = "".join(
        f"<tr><td><a style='color:#38bdf8' href='/sessions/{_e(s.agent_id)}'>{_e(s.agent_id)}</a></td>"
        f"<td>{_e(s.key)}</td><td>{s.call_count}</td><td>{_e(sorted(s.labels))}</td></tr>"
        for s in sessions
    )
    body = f"""
    <table>
      <thead><tr><th>Agent</th><th>Session Key</th><th>Calls</th><th>Taint Labels</th></tr></thead>
      <tbody>{trs or "<tr><td colspan='4'>No active sessions.</td></tr>"}</tbody>
    </table>
    """
    return _render_page("Active Sessions", body, csrf, "/sessions")


@ui_router.get("/sessions/{agent_id}", response_class=HTMLResponse)
async def ui_session_detail(request: Request, agent_id: str) -> Response:
    gw = _gw(request)
    csrf = _csrf_token(request)
    sessions = [s for s in gw.taint.active_sessions() if s.agent_id == agent_id]
    if not sessions:
        return _render_page(f"Session: {agent_id}", "<p>No active taint session for this agent.</p>", csrf, "/sessions")
    blocks = ""
    for s in sessions:
        calls = "".join(
            f"<li>{_e(h['server'])}.{_e(h['tool'])} — <strong>{_e(h['decision'])}</strong> ({_e(h['labels'])})</li>"
            for h in s.history
        )
        blocks += f"""<div class="card">
          <h3>Key: {_e(s.key)} | Labels: {_e(sorted(s.labels))} | Calls: {s.call_count}</h3>
          <ul>{calls or "<li>No calls recorded.</li>"}</ul>
        </div>"""
    return _render_page(f"Session: {agent_id}", blocks, csrf, "/sessions")
