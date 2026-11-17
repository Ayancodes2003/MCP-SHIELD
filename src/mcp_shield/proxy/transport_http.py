"""Streamable HTTP upstream client."""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

from mcp_shield.config import ServerConfig
from mcp_shield.proxy.upstream import UpstreamError, UpstreamResult


def parse_sse(text: str) -> list[dict[str, Any]]:
    """Extract JSON-RPC objects from the `data:` fields of an SSE body."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines)
        data_lines.clear()
        try:
            obj = json.loads(payload)
        except ValueError:
            return
        if isinstance(obj, dict):
            messages.append(obj)

    for line in text.splitlines():
        if not line:
            flush()
        elif line.startswith("data:"):
            data_lines.append(line[5:].removeprefix(" "))
    flush()
    return messages


class HttpUpstream:
    """Forwards JSON-RPC messages to a Streamable HTTP MCP server."""

    def __init__(
        self,
        cfg: ServerConfig,
        *,
        timeout_s: float,
        max_response_bytes: int,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        assert cfg.url is not None
        self._url = cfg.url
        self._max = max_response_bytes
        self._creds = {h: os.environ[v] for h, v in cfg.header_env.items() if v in os.environ}
        self._client = httpx.AsyncClient(
            timeout=timeout_s, transport=transport, follow_redirects=False, trust_env=cfg.use_env_proxy
        )

    async def send(
        self, message: dict[str, Any], session_id: str | None = None, protocol_version: str | None = None
    ) -> UpstreamResult:
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **self._creds}
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        if protocol_version:
            headers["MCP-Protocol-Version"] = protocol_version
        try:
            async with self._client.stream("POST", self._url, json=message, headers=headers) as resp:
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max:
                        raise UpstreamError("upstream response exceeds size limit")
                ctype = resp.headers.get("content-type", "")
                sid = resp.headers.get("mcp-session-id")
                status = resp.status_code
        except httpx.HTTPError as exc:
            raise UpstreamError(f"upstream request failed: {exc.__class__.__name__}") from exc
        text = body.decode("utf-8", errors="replace")
        if status in (202, 204) or not text.strip():
            return UpstreamResult(status=status, messages=[], session_id=sid)
        if ctype.startswith("text/event-stream"):
            return UpstreamResult(status=status, messages=parse_sse(text), session_id=sid)
        try:
            obj = json.loads(text)
        except ValueError as exc:
            raise UpstreamError("upstream returned invalid JSON") from exc
        items = obj if isinstance(obj, list) else [obj]
        return UpstreamResult(status=status, messages=[m for m in items if isinstance(m, dict)], session_id=sid)

    async def aclose(self) -> None:
        await self._client.aclose()
