"""Build a gateway (or direct connections) in front of mock servers, all in-process on loopback ports."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.server.fastmcp import FastMCP

from evals.harness.fixtures import AGENTS, LABELS, TOKEN
from mcp_shield.auth.tokens import hash_token
from mcp_shield.config import GatewayConfig, ServerConfig
from mcp_shield.main import create_app
from mcp_shield.policy.agents import AgentsFile
from mcp_shield.proxy.router import Gateway
from mcp_shield.taint.labels import ToolLabels


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ServerThread:
    """An ASGI app served by uvicorn on a background thread."""

    def __init__(self, app: Any, port: int) -> None:
        self.port = port
        self._server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.time() + 15
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)


@dataclass
class EvalStack:
    """Client sessions per server alias, via the gateway (`gateway` set) or directly to the mock servers."""

    gateway: Gateway | None
    sessions: dict[str, ClientSession] = field(default_factory=dict)

    def session(self, alias: str) -> ClientSession:
        return self.sessions[alias]

    def reset(self) -> None:
        """Forget per-run gateway state so the next scenario starts clean (pins and approvals are kept)."""
        gw = self.gateway
        if gw is not None:
            gw.reset_session_state()


@asynccontextmanager
async def eval_stack(
    servers: dict[str, Callable[[], FastMCP]],
    overrides: dict[str, Any] | None = None,
    approve: bool = True,
    via_gateway: bool = True,
) -> AsyncIterator[EvalStack]:
    """Start the mock servers (and a gateway); pin and approve every tool; open one client per server."""
    threads: list[ServerThread] = []
    gateway: Gateway | None = None
    upstream_urls: dict[str, str] = {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        try:
            for alias, factory in servers.items():
                port = free_port()
                thread = ServerThread(factory().streamable_http_app(), port)
                thread.start()
                threads.append(thread)
                upstream_urls[alias] = f"http://127.0.0.1:{port}/mcp"
            headers: dict[str, str] = {}
            urls = upstream_urls
            if via_gateway:
                raw: dict[str, Any] = {
                    "database_url": f"sqlite:///{Path(tmp) / 'eval.db'}",
                    "servers": {a: ServerConfig(url=u).model_dump() for a, u in upstream_urls.items()},
                    "auth": {"mode": "static", "tokens": [{"sha256": hash_token(TOKEN), "agent_id": "analyst"}]},
                    "rate_limit": {"enabled": False},
                    **(overrides or {}),
                }
                gateway = Gateway(
                    GatewayConfig.model_validate(raw),
                    agents=AgentsFile.model_validate(AGENTS),
                    labels=ToolLabels(LABELS),
                )
                gw_thread = ServerThread(create_app(gateway=gateway), free_port())
                gw_thread.start()
                threads.append(gw_thread)
                headers = {"Authorization": f"Bearer {TOKEN}"}
                urls = {a: f"http://127.0.0.1:{gw_thread.port}/mcp/{a}" for a in servers}
            stack = EvalStack(gateway=gateway)
            async with AsyncExitStack() as exits:
                for alias, url in urls.items():
                    read, write, _ = await exits.enter_async_context(streamablehttp_client(url, headers=headers))
                    session = await exits.enter_async_context(ClientSession(read, write))
                    await session.initialize()
                    stack.sessions[alias] = session
                if via_gateway and approve and gateway is not None:
                    for alias in servers:  # a first tools/list pins everything as pending
                        await stack.session(alias).list_tools()
                    for pin in gateway.registry.list():
                        gateway.registry.approve(pin.server, pin.tool, "eval-harness", force=True)
                yield stack
        finally:
            for t in reversed(threads):
                t.stop()
            if gateway is not None:
                gateway.engine.dispose()
