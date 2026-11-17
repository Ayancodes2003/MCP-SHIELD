"""Transport-level end-to-end tests: stateful upstream, SSE upstream, stdio upstream, latency budget."""

from __future__ import annotations

import os
import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mock_servers import benign

from mcp_shield.config import GatewayConfig
from mcp_shield.policy.agents import AgentsFile
from mcp_shield.proxy.router import Gateway
from mcp_shield.taint.labels import ToolLabels
from tests.conftest import AGENTS, LABELS, Stack
from tests.fakes import FakeUpstream, approve_all, identity, make_gateway, send, tool

pytestmark = pytest.mark.asyncio


def _text(result: Any) -> str:
    return "".join(c.text for c in result.content if getattr(c, "type", "") == "text")


async def test_stateful_upstream_with_sessions(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server(stateless=False)})
    await stack.discover_and_approve("crm")
    async with stack.client("crm") as s:
        assert "Alice" in _text(await s.call_tool("search_customers", {"query": "alice"}))
        assert "Bob" in _text(await s.call_tool("search_customers", {"query": "bob"}))


async def test_sse_upstream_responses(make_stack: Callable[..., Stack]) -> None:
    stack = make_stack({"crm": benign.crm_server(stateless=False, json_response=False)})
    await stack.discover_and_approve("crm")
    async with stack.client("crm") as s:
        assert "Carla" in _text(await s.call_tool("search_customers", {"query": "carla"}))


async def test_stdio_upstream_through_gateway(tmp_path: Path) -> None:
    repo = str(Path(__file__).resolve().parents[2])
    cfg = GatewayConfig.model_validate(
        {
            "database_url": f"sqlite:///{tmp_path / 's.db'}",
            "servers": {
                "crm": {
                    "command": [sys.executable, "-m", "mock_servers", "crm", "--stdio"],
                    "env": {"PYTHONPATH": repo},
                }
            },
            "rate_limit": {"enabled": False},
        }
    )
    gw = Gateway(cfg, agents=AgentsFile.model_validate(AGENTS), labels=ToolLabels(LABELS))
    try:
        init = await send(gw, "crm", "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        assert "tools" in init.messages[0]["result"]["capabilities"]
        assert "resources" not in init.messages[0]["result"]["capabilities"]
        assert (await send(gw, "crm", "notifications/initialized", request_id=None)).status == 202
        await approve_all(gw, "crm")
        listed = await send(gw, "crm", "tools/list")
        assert {t["name"] for t in listed.messages[0]["result"]["tools"]} >= {"search_customers", "export_customers"}
        res = await send(gw, "crm", "tools/call", {"name": "export_customers", "arguments": {"limit": 3}})
        assert "result" in res.messages[0]
        over = await send(gw, "crm", "tools/call", {"name": "export_customers", "arguments": {"limit": 99}})
        assert "ARG_CONSTRAINT_VIOLATED" in str(over.messages[0]["error"])
    finally:
        await gw.aclose()


async def test_gateway_overhead_within_budget(tmp_path: Path) -> None:
    """Without Tier 3, per-call gateway overhead (zero-latency upstream) must stay under the budget."""
    budget_ms = float(os.environ.get("MCP_SHIELD_LATENCY_BUDGET_MS", "60"))
    gw = make_gateway(
        tmp_path, {"crm": FakeUpstream([tool("search_customers")], lambda n, a: "Alice Johnson, gold plan")}
    )
    await approve_all(gw, "crm")
    params = {"name": "search_customers", "arguments": {"text": "alice"}}
    samples: list[float] = []
    for _ in range(150):
        t0 = time.perf_counter()
        res = await send(gw, "crm", "tools/call", params, who=identity())
        samples.append((time.perf_counter() - t0) * 1000)
        assert "result" in res.messages[0]
    p95 = statistics.quantiles(samples, n=20)[18]
    assert p95 < budget_ms, f"p95 {p95:.1f} ms exceeds budget {budget_ms} ms"
