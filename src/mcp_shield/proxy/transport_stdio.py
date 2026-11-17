"""Stdio upstream: spawns a configured MCP server and speaks newline-delimited JSON-RPC."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from mcp_shield.config import ServerConfig
from mcp_shield.proxy.upstream import UpstreamError, UpstreamResult

# Gateway secrets must not leak into upstream child processes.
_INHERITED_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "HOME", "USERPROFILE", "TEMP", "TMP", "LANG", "PYTHONPATH")


class StdioUpstream:
    """One long-lived child process; requests are serialized."""

    # A single process serves all clients, so MCP initialization is owned by the gateway.
    shared_session = True

    def __init__(self, cfg: ServerConfig, *, timeout_s: float, max_line_bytes: int) -> None:
        assert cfg.command
        self.generation = 0
        self._command = list(cfg.command)
        self._env = {k: os.environ[k] for k in _INHERITED_ENV if k in os.environ} | cfg.env
        self._timeout = timeout_s
        self._max_line = max_line_bytes
        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()

    async def _ensure(self) -> asyncio.subprocess.Process:
        if self._proc is None or self._proc.returncode is not None:
            try:
                self._proc = await asyncio.create_subprocess_exec(
                    *self._command,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    env=self._env,
                    limit=self._max_line,
                )
            except OSError as exc:
                raise UpstreamError(f"cannot start upstream: {exc.__class__.__name__}") from exc
            self.generation += 1
        return self._proc

    async def send(
        self, message: dict[str, Any], session_id: str | None = None, protocol_version: str | None = None
    ) -> UpstreamResult:
        async with self._lock:
            proc = await self._ensure()
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps(message).encode() + b"\n")
            await proc.stdin.drain()
            if "id" not in message or "method" not in message:
                return UpstreamResult(status=202)
            collected: list[dict[str, Any]] = []
            try:
                async with asyncio.timeout(self._timeout):
                    while True:
                        line = await proc.stdout.readline()
                        if not line:
                            raise UpstreamError("upstream closed the connection")
                        try:
                            obj = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(obj, dict):
                            continue
                        collected.append(obj)
                        if obj.get("id") == message["id"] and "method" not in obj:
                            return UpstreamResult(status=200, messages=collected)
            except TimeoutError as exc:
                raise UpstreamError("upstream timed out") from exc
            except (ValueError, asyncio.LimitOverrunError) as exc:
                raise UpstreamError("upstream line too long") from exc

    async def aclose(self) -> None:
        if self._proc and self._proc.returncode is None:
            self._proc.terminate()
            await self._proc.wait()
