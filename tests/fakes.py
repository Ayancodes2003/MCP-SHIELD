"""Test doubles: an in-memory upstream and gateway builders (no network)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from mcp_shield.auth.identity import AgentIdentity, build_identity
from mcp_shield.auth.tokens import hash_token
from mcp_shield.config import GatewayConfig
from mcp_shield.policy.agents import AgentsFile
from mcp_shield.proxy import jsonrpc
from mcp_shield.proxy.router import Gateway, RouterResult
from mcp_shield.proxy.session import RequestMeta
from mcp_shield.proxy.upstream import UpstreamError, UpstreamResult
from mcp_shield.taint.labels import ToolLabels
from tests.conftest import AGENTS, LABELS


def tool(name: str, description: str = "A harmless tool.", props: dict[str, Any] | None = None) -> dict[str, Any]:
    properties = props if props is not None else {"text": {"type": "string"}}
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": list(properties)},
    }


class FakeUpstream:
    """Speaks just enough MCP for router tests."""

    def __init__(
        self,
        tools: list[dict[str, Any]],
        handler: Callable[[str, dict[str, Any]], Any] | None = None,
        capabilities: dict[str, Any] | None = None,
    ) -> None:
        self.tools = tools
        self.handler = handler or (lambda name, args: f"ok:{name}")
        self.capabilities = capabilities or {"tools": {}, "resources": {}, "prompts": {}}
        self.seen: list[dict[str, Any]] = []
        self.fail = False
        self.drop_response = False
        self.error_on_call = False

    async def send(
        self, message: dict[str, Any], session_id: str | None = None, protocol_version: str | None = None
    ) -> UpstreamResult:
        self.seen.append(message)
        if self.fail:
            raise UpstreamError("down")
        method = message.get("method")
        mid = message.get("id")
        if "id" not in message:
            return UpstreamResult(status=202)
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": dict(self.capabilities), "serverInfo": {}}
            return UpstreamResult(messages=[jsonrpc.result_response(mid, result)], session_id="up-sid")
        if method == "tools/list":
            return UpstreamResult(messages=[jsonrpc.result_response(mid, {"tools": self.tools})])
        if method == "tools/call":
            if self.drop_response:
                return UpstreamResult(messages=[])
            if self.error_on_call:
                return UpstreamResult(messages=[jsonrpc.error_response(mid, -32000, "boom")])
            params = message["params"]
            out = self.handler(params["name"], params.get("arguments", {}))
            return UpstreamResult(
                messages=[jsonrpc.result_response(mid, {"content": [{"type": "text", "text": str(out)}]})]
            )
        return UpstreamResult(messages=[jsonrpc.result_response(mid, {})])

    async def aclose(self) -> None:
        return None


def make_gateway(
    tmp_path: Path, upstreams: dict[str, Any], components: dict[str, Any] | None = None, **overrides: Any
) -> Gateway:
    raw: dict[str, Any] = {
        "database_url": f"sqlite:///{tmp_path / 'g.db'}",
        "auth": {"mode": "static", "tokens": [{"sha256": hash_token("t"), "agent_id": "analyst"}]},
        "rate_limit": {"enabled": False},
        **overrides,
    }
    cfg = GatewayConfig.model_validate(raw)
    return Gateway(
        cfg,
        agents=AgentsFile.model_validate(AGENTS),
        labels=ToolLabels(LABELS),
        upstreams=upstreams,
        **(components or {}),
    )


def identity(agent_id: str = "analyst") -> AgentIdentity:
    return build_identity(agent_id, [], AgentsFile.model_validate(AGENTS))


async def send(
    gw: Gateway,
    alias: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    who: AgentIdentity | None = None,
    meta: RequestMeta | None = None,
    request_id: int | None = 1,
) -> RouterResult:
    body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        body["id"] = request_id
    if params is not None:
        body["params"] = params
    import json

    msg = jsonrpc.parse_message(json.dumps(body).encode())
    return await gw.handle(who or identity(), alias, msg, meta or RequestMeta())


async def approve_all(gw: Gateway, alias: str) -> None:
    await send(gw, alias, "tools/list")
    for pin in gw.registry.list(server=alias):
        gw.registry.approve(pin.server, pin.tool, "test", force=True)


def error_of(result: RouterResult) -> dict[str, Any]:
    err: dict[str, Any] = result.messages[0]["error"]
    return err
