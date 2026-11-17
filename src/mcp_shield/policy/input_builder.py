"""Build the policy input document."""

from __future__ import annotations

import posixpath
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from mcp_shield.auth.identity import AgentIdentity


def normalize_path(value: str) -> str:
    """Canonicalise a path: repeated percent-decoding, backslashes to slashes, dot-segments resolved.

    Returns "" for values containing NUL (never inside an allowed root).
    """
    for _ in range(5):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    if "\x00" in value:
        return ""
    value = value.replace("\\", "/")
    return posixpath.normpath(value) if value else ""


def build_input(
    *,
    identity: AgentIdentity,
    server: str,
    tool: str,
    arguments: dict[str, Any],
    labels: list[str],
    detection: dict[str, Any],
    taint: list[str],
    call_count: int,
    data_derived_from_private: bool,
) -> dict[str, Any]:
    """Assemble the document queried by both policy backends."""
    return {
        "identity": {
            "agent_id": identity.agent_id,
            "tenant": identity.tenant,
            "roles": identity.roles,
            "scopes": identity.scopes,
        },
        "server": server,
        "tool": tool,
        "arguments": arguments,
        "normalized": {k: normalize_path(v) for k, v in arguments.items() if isinstance(v, str)},
        "labels": labels,
        "detection": {
            "max_score": detection.get("max_score", 0.0),
            "labels": detection.get("labels", []),
            "tiers_fired": detection.get("tiers_fired", []),
        },
        "session": {
            "taint": sorted(taint),
            "call_count": call_count,
            "data_derived_from_private": data_derived_from_private,
        },
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
    }
