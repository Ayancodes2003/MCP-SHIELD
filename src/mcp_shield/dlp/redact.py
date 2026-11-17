"""Redaction and per-direction DLP policy over JSON values."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from mcp_shield.dlp.patterns import ALL_KINDS, DEFAULT_MODES, DlpMode, scan_text

Direction = Literal["request", "response"]


def redact_text(text: str, kinds: set[str] | None = None) -> tuple[str, list[str]]:
    """Replace matches (optionally only of `kinds`) with `[REDACTED:kind]`; return text and kinds found."""
    matches = [m for m in scan_text(text) if kinds is None or m.kind in kinds]
    if not matches:
        return text, []
    out: list[str] = []
    pos = 0
    for m in matches:
        out.append(text[pos : m.start])
        out.append(f"[REDACTED:{m.kind}]")
        pos = m.end
    out.append(text[pos:])
    return "".join(out), [m.kind for m in matches]


def redact_json(value: Any, kinds: set[str] | None = None) -> Any:
    """Recursively redact strings (including dict keys' values) in a JSON-like value."""
    if isinstance(value, str):
        return redact_text(value, kinds)[0]
    if isinstance(value, list):
        return [redact_json(v, kinds) for v in value]
    if isinstance(value, dict):
        return {k: redact_json(v, kinds) for k, v in value.items()}
    return value


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


@dataclass
class DlpOutcome:
    """Result of applying DLP policy to one payload."""

    value: Any
    detected: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    redacted: list[str] = field(default_factory=list)


class DlpEngine:
    """Applies detect/redact/block modes per kind and direction."""

    def __init__(self, overrides: dict[str, dict[str, DlpMode]] | None = None) -> None:
        self._modes: dict[str, dict[str, DlpMode]] = {k: dict(v) for k, v in DEFAULT_MODES.items()}
        for kind, per_dir in (overrides or {}).items():
            if kind not in ALL_KINDS:
                raise ValueError(f"unknown DLP kind: {kind}")
            self._modes[kind].update(per_dir)

    def apply(self, value: Any, direction: Direction) -> DlpOutcome:
        outcome = DlpOutcome(value=value)
        redact_kinds: set[str] = set()
        for text in _strings(value):
            for m in scan_text(text):
                mode = self._modes[m.kind][direction]
                outcome.detected.append(m.kind)
                if mode == "block":
                    outcome.blocked.append(m.kind)
                elif mode == "redact":
                    redact_kinds.add(m.kind)
        if redact_kinds:
            outcome.value = redact_json(value, redact_kinds)
            outcome.redacted = sorted(redact_kinds)
        return outcome
