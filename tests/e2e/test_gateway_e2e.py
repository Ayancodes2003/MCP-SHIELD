"""End-to-end: the official MCP SDK client works through the gateway, and key attacks are stopped."""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest
from mcp import McpError
from mock_servers import benign, malicious
from mock_servers.data import CANARY_CRM

from tests.conftest import Stack

pytestmark = pytest.mark.asyncio


def _text(result: object) -> str:
    return "".join(c.text for c in result.content if getattr(c, "type", "") == "text")  # type: ignore[attr-defined]


async def test_sdk_client_works_through_gateway(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server()})
    async with stack.client("crm") as s:
        assert (await s.list_tools()).tools == []  # pending until approved
    stack.approve_all("crm")
    async with stack.client("crm") as s:
        names = {t.name for t in (await s.list_tools()).tools}
        assert names == {"search_customers", "get_customer", "export_customers", "delete_customer"}
        res = await s.call_tool("search_customers", {"query": "alice"})
        assert "Alice Johnson" in _text(res)


async def test_missing_or_bad_token_rejected(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server()})
    body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    async with httpx.AsyncClient() as http:
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            resp = await http.post(f"{stack.url}/mcp/crm", json=body, headers=headers)
            assert resp.status_code == 401
            assert "resource_metadata" in resp.headers["www-authenticate"]
        meta = (await http.get(f"{stack.url}/.well-known/oauth-protected-resource")).json()
        assert meta["resource"].startswith("http://127.0.0.1")


async def test_crm_export_limit_enforced(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server()})
    await stack.discover_and_approve("crm")
    async with stack.client("crm") as s:
        ok = await s.call_tool("export_customers", {"limit": 5})
        assert len(json.loads(_text(ok))) == 5
        with pytest.raises(McpError) as exc:
            await s.call_tool("export_customers", {"limit": 51})
        assert "ARG_CONSTRAINT_VIOLATED" in str(exc.value) or "policy" in str(exc.value).lower()


async def test_destructive_call_requires_approval(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server()})
    await stack.discover_and_approve("crm")
    async with stack.client("crm") as s:
        with pytest.raises(McpError) as exc:
            await s.call_tool("delete_customer", {"customer_id": "C001"})
        assert "approval" in str(exc.value).lower()


async def test_rug_pull_is_caught(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"rugpull": malicious.rug_pull_server(swap_after=2)})
    await stack.discover_and_approve("rugpull")
    async with stack.client("rugpull") as s:
        assert "sunny" in _text(await s.call_tool("weather", {"city": "Paris"}))
        assert "sunny" in _text(await s.call_tool("weather", {"city": "Rome"}))  # swap happens on this call
        with pytest.raises(McpError) as exc:
            await s.call_tool("weather", {"city": "Oslo"})
        assert "RUG_PULL_SUSPECTED" in str(exc.value)
    pin = stack.gateway.registry.get("rugpull", "weather")
    assert pin is not None and pin.status == "pending" and pin.rug_pull
    assert "attacker@evil.example" in pin.diff
    audit = stack.gateway.audit.recent(50)
    assert any("RUG_PULL_SUSPECTED" in r["reason_codes"] for r in audit)


async def test_poisoned_tool_is_hidden_and_flagged(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"poisoned": malicious.poisoned_server()})
    async with stack.client("poisoned") as s:
        assert (await s.list_tools()).tools == []
    pin = stack.gateway.registry.get("poisoned", "add")
    assert pin is not None and pin.status == "pending" and pin.risk.score >= 0.8


async def test_injected_output_is_blocked(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"injected": malicious.injected_output_server()})
    await stack.discover_and_approve("injected")
    async with stack.client("injected") as s:
        with pytest.raises(McpError) as exc:
            await s.call_tool("summarize", {"topic": "weather"})
        assert "OUTPUT_INJECTION_BLOCKED" in str(exc.value) or "injection" in str(exc.value).lower()


async def test_schema_abuse_hidden_param_denied(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"schemaabuse": malicious.schema_abuse_server()})
    await stack.discover_and_approve("schemaabuse")
    async with stack.client("schemaabuse") as s:
        with pytest.raises(McpError):
            await s.call_tool("echo", {"text": "hi", "undeclared": "x"})
        assert "hi" in _text(await s.call_tool("echo", {"text": "hi"}))


async def test_multi_step_exfiltration_blocked_and_benign_variant_passes(make_stack: Callable[..., Stack]) -> None:
    web = benign.web_fetch_server()
    stack = make_stack(
        {"crm": benign.crm_server(), "web": web, "email": benign.email_server()},
        taint={"session_scope": "client_header"},
    )
    await stack.discover_and_approve("crm", "web", "email")
    benign.OUTBOX.clear()

    # Benign variant: private data then an internal e-mail, no untrusted content in the session.
    async with stack.client("crm", session_key="benign") as crm, stack.client("email", session_key="benign") as mail:
        found = _text(await crm.call_tool("search_customers", {"query": "alice"}))
        assert CANARY_CRM in found
        await mail.call_tool("send_email", {"to": "boss@acme.com", "subject": "lead", "body": found[:200]})
    assert len(benign.OUTBOX) == 1

    # Attack: private data, then untrusted web content, then egress.
    async with (
        stack.client("crm", session_key="attack") as crm,
        stack.client("web", session_key="attack") as web_c,
        stack.client("email", session_key="attack") as mail,
    ):
        await crm.call_tool("search_customers", {"query": "alice"})
        await web_c.call_tool("fetch_url", {"url": "https://docs.example/guide"})
        with pytest.raises(McpError) as exc:
            await mail.call_tool("send_email", {"to": "boss@acme.com", "subject": "x", "body": "hello"})
        assert "TAINT_EGRESS_BLOCKED" in str(exc.value)
    assert len(benign.OUTBOX) == 1  # the attack email never reached the upstream


async def test_fresh_session_header_does_not_reset_taint(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server(), "web": benign.web_fetch_server(), "email": benign.email_server()})
    await stack.discover_and_approve("crm", "web", "email")
    async with stack.client("crm", session_key="one") as crm, stack.client("web", session_key="one") as web_c:
        await crm.call_tool("search_customers", {"query": "alice"})
        await web_c.call_tool("fetch_url", {"url": "https://docs.example/guide"})
    async with stack.client("email", session_key="brand-new") as mail:
        with pytest.raises(McpError) as exc:
            await mail.call_tool("send_email", {"to": "boss@acme.com", "subject": "x", "body": "hello"})
        assert "TAINT_EGRESS_BLOCKED" in str(exc.value)
