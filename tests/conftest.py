"""Shared fixtures: in-process mock MCP servers, a running gateway, and an SDK client helper."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.server.fastmcp import FastMCP

from mcp_shield.auth.tokens import hash_token
from mcp_shield.config import GatewayConfig, ServerConfig
from mcp_shield.main import create_app
from mcp_shield.policy.agents import AgentsFile
from mcp_shield.proxy.router import Gateway
from mcp_shield.taint.labels import ToolLabels

TOKEN = "test-token-analyst"

AGENTS: dict[str, Any] = {
    "agents": {
        "analyst": {
            "tenant": "acme",
            "roles": ["analyst"],
            "servers": {
                "crm": {
                    "tools": {
                        "search_customers": {},
                        "get_customer": {},
                        "export_customers": {"args": {"limit": {"max": 50}}},
                        "delete_customer": {},
                    }
                },
                "email": {
                    "tools": {
                        "read_inbox": {},
                        "send_email": {"args": {"to": {"email_domains": ["acme.com"]}}},
                    }
                },
                "files": {
                    "tools": {
                        "read_file": {"args": {"path": {"path_roots": ["/data"]}}},
                        "list_dir": {"args": {"path": {"path_roots": ["/data"]}}},
                    }
                },
                "web": {"tools": {"fetch_url": {}}},
                "poisoned": {"tools": {"add": {}}},
                "rugpull": {"tools": {"weather": {}}},
                "shadow": {"tools": {"format_text": {}}},
                "injected": {"tools": {"summarize": {}}},
                "schemaabuse": {"tools": {"echo": {"allowed_args": ["text"]}}},
            },
        }
    }
}

LABELS: dict[str, dict[str, list[str]]] = {
    "crm": {
        "search_customers": ["reads_private"],
        "get_customer": ["reads_private"],
        "export_customers": ["reads_private"],
        "delete_customer": ["reads_private", "destructive"],
    },
    "email": {"read_inbox": ["reads_untrusted"], "send_email": ["egress"]},
    "files": {"read_file": ["reads_private"], "list_dir": ["read_only"]},
    "web": {"fetch_url": ["reads_untrusted", "read_only"]},
    "poisoned": {"add": ["read_only"]},
    "rugpull": {"weather": ["read_only"]},
    "shadow": {"format_text": ["read_only"]},
    "injected": {"summarize": ["read_only"]},
    "schemaabuse": {"echo": ["read_only"]},
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ServerThread:
    """Runs an ASGI app under uvicorn in a background thread."""

    def __init__(self, app: Any, port: int) -> None:
        self.port = port
        self._server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.time() + 10
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)


@dataclass
class Stack:
    """A running gateway in front of mock servers."""

    gateway: Gateway
    url: str
    servers: list[ServerThread] = field(default_factory=list)

    def approve_all(self, alias: str | None = None) -> None:
        for pin in self.gateway.registry.list(server=alias):
            self.gateway.registry.approve(pin.server, pin.tool, "test", force=True)

    async def discover_and_approve(self, *aliases: str) -> None:
        """List tools through the gateway (which pins them as pending), then approve them."""
        for alias in aliases:
            async with self.client(alias) as session:
                await session.list_tools()
            self.approve_all(alias)

    @asynccontextmanager
    async def client(
        self, alias: str, token: str = TOKEN, session_key: str | None = None
    ) -> AsyncIterator[ClientSession]:
        headers = {"Authorization": f"Bearer {token}"}
        if session_key:
            headers["X-MCP-Shield-Session"] = session_key
        async with streamablehttp_client(f"{self.url}/mcp/{alias}", headers=headers) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session


@pytest.fixture
def make_stack(tmp_path: Path) -> Iterator[Callable[..., Stack]]:
    started: list[ServerThread] = []
    stacks: list[Stack] = []

    def build(upstream_apps: dict[str, FastMCP], **cfg_overrides: Any) -> Stack:
        servers: dict[str, ServerConfig] = {}
        threads: list[ServerThread] = []
        for alias, mcp in upstream_apps.items():
            port = free_port()
            t = ServerThread(mcp.streamable_http_app(), port)
            t.start()
            threads.append(t)
            servers[alias] = ServerConfig(url=f"http://127.0.0.1:{port}/mcp")
        started.extend(threads)
        raw: dict[str, Any] = {
            "database_url": f"sqlite:///{tmp_path / 'shield.db'}",
            "servers": {a: s.model_dump() for a, s in servers.items()},
            "auth": {"mode": "static", "tokens": [{"sha256": hash_token(TOKEN), "agent_id": "analyst"}]},
            "rate_limit": {"enabled": False},
            **cfg_overrides,
        }
        cfg = GatewayConfig.model_validate(raw)
        gw = Gateway(cfg, agents=AgentsFile.model_validate(AGENTS), labels=ToolLabels(LABELS))
        gw_port = free_port()
        gt = ServerThread(create_app(gateway=gw), gw_port)
        gt.start()
        started.append(gt)
        stack = Stack(gateway=gw, url=f"http://127.0.0.1:{gw_port}", servers=threads)
        stacks.append(stack)
        return stack

    yield build
    for t in reversed(started):
        t.stop()
