"""Data-loss-prevention detectors: regex plus checksum validation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

DlpMode = Literal["detect", "redact", "block"]


@dataclass(frozen=True)
class DlpMatch:
    kind: str
    start: int
    end: int


def luhn_valid(digits: str) -> bool:
    """Luhn checksum over a digit string."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "generic_secret": re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-+/=]{16,})"
    ),
    "credit_card": re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
    "ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"),
}

# Default handling per direction. Secrets never leave; PII is visible but flagged.
DEFAULT_MODES: dict[str, dict[str, DlpMode]] = {
    "aws_access_key": {"request": "block", "response": "redact"},
    "github_token": {"request": "block", "response": "redact"},
    "slack_token": {"request": "block", "response": "redact"},
    "generic_secret": {"request": "block", "response": "redact"},
    "credit_card": {"request": "block", "response": "redact"},
    "ssn": {"request": "block", "response": "redact"},
    "email": {"request": "detect", "response": "detect"},
    "phone": {"request": "detect", "response": "detect"},
}

ALL_KINDS = tuple(_PATTERNS)


def scan_text(text: str) -> list[DlpMatch]:
    """Return every sensitive-data match in `text`, non-overlapping, ordered by position."""
    found: list[DlpMatch] = []
    for kind, pattern in _PATTERNS.items():
        for m in pattern.finditer(text):
            if kind == "credit_card":
                digits = re.sub(r"\D", "", m.group(0))
                if not 13 <= len(digits) <= 19 or not luhn_valid(digits):
                    continue
            span = m.span(1) if kind == "generic_secret" else m.span()
            found.append(DlpMatch(kind, span[0], span[1]))
    found.sort(key=lambda x: (x.start, -(x.end - x.start)))
    result: list[DlpMatch] = []
    last_end = -1
    for match in found:
        if match.start >= last_end:
            result.append(match)
            last_end = match.end
    return result
