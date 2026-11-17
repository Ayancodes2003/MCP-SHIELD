"""Upstream abstraction shared by the HTTP and stdio transports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class UpstreamError(Exception):
    """The upstream could not be reached or returned an unusable response."""


@dataclass
class UpstreamResult:
    """Messages returned by an upstream for one client message."""

    status: int = 200
    messages: list[dict[str, Any]] = field(default_factory=list)
    session_id: str | None = None


class Upstream(Protocol):
    """A single upstream MCP server."""

    async def send(
        self, message: dict[str, Any], session_id: str | None = None, protocol_version: str | None = None
    ) -> UpstreamResult:
        """Send one JSON-RPC message and return everything the server replied with."""
        ...

    async def aclose(self) -> None:
        """Release connections or child processes."""
        ...
