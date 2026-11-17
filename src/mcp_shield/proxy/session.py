"""Request metadata extracted from HTTP headers."""

from __future__ import annotations

import re
from dataclasses import dataclass

SESSION_HEADER = "x-mcp-shield-session"
_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
DEFAULT_SESSION_KEY = "default"


@dataclass(frozen=True)
class RequestMeta:
    """Per-request session information.

    `session_key` scopes taint (always combined with the authenticated agent id, so sessions cannot be
    shared or fixated across agents). `session_id` and `protocol_version` are forwarded to the upstream.
    """

    session_key: str = DEFAULT_SESSION_KEY
    session_id: str | None = None
    protocol_version: str | None = None


def clean_session_key(raw: str | None) -> str:
    """Accept only a bounded, safe charset; anything else falls back to the default session."""
    return raw if raw and _KEY_RE.match(raw) else DEFAULT_SESSION_KEY
