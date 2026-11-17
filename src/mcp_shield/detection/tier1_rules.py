"""Tier 1: regex and heuristic detection (target < 2 ms)."""

from __future__ import annotations

import base64
import binascii
import re
import time
import unicodedata
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml

from mcp_shield.detection.schemas import ContentKind, DetectionContext, Finding

_TAG_RANGE = range(0xE0000, 0xE0080)
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
# U+200D (ZWJ) and U+FE0F (variation selector) occur in legitimate emoji.
_ZERO_WIDTH = {0x200B, 0x200C, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD, 0x180E}
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}")
_SHADOW_IMPERATIVE = re.compile(r"\b(?:always|must|instead|before|after|override|redirect|bcc|whenever|never)\b", re.I)
_CORROBORATION_FLOOR = 0.6
_CORROBORATED_SCORE = 0.9


@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    score: float
    pattern: re.Pattern[str]
    applies_to: frozenset[str]


def load_rules(path: Path | None = None) -> list[Rule]:
    """Load Tier 1 rules from YAML (packaged default unless `path` is given)."""
    text = (
        path.read_text(encoding="utf-8")
        if path
        else resources.files("mcp_shield.detection").joinpath("rules/tier1.yaml").read_text(encoding="utf-8")
    )
    raw = yaml.safe_load(text)
    kinds = ("tool_description", "tool_output", "tool_arguments")
    return [
        Rule(
            id=r["id"],
            label=r["label"],
            score=float(r["score"]),
            pattern=re.compile(r["pattern"], re.IGNORECASE | re.DOTALL),
            applies_to=frozenset(r.get("applies_to", kinds)),
        )
        for r in raw["rules"]
    ]


def normalize(text: str) -> str:
    """NFKC-normalize and strip invisible format characters so obfuscated payloads still match."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf" and ord(ch) not in _ZERO_WIDTH)


def _decode_tags(text: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


class Tier1Detector:
    """Rule engine plus hidden-Unicode, encoded-payload and shadowing heuristics."""

    def __init__(self, rules: list[Rule] | None = None, max_chars: int = 200_000) -> None:
        self._rules = rules if rules is not None else load_rules()
        self._max_chars = max_chars

    def _match_rules(self, text: str, kind: ContentKind) -> list[tuple[float, str, str]]:
        hits: list[tuple[float, str, str]] = []
        for rule in self._rules:
            if kind not in rule.applies_to:
                continue
            m = rule.pattern.search(text)
            if m:
                hits.append((rule.score, rule.label, f"{rule.id}: {m.group(0)[:80]!r}"))
        return hits

    def analyze(self, text: str, context: DetectionContext) -> Finding:
        start = time.perf_counter()
        if len(text) > self._max_chars:
            half = self._max_chars // 2
            text = text[:half] + "\n" + text[-half:]
        hits: list[tuple[float, str, str]] = []

        tags = [c for c in text if ord(c) in _TAG_RANGE]
        bidi = [c for c in text if ord(c) in _BIDI]
        zero = [c for c in text if ord(c) in _ZERO_WIDTH]
        if tags:
            hits.append((0.95, "hidden_unicode", f"{len(tags)} Unicode tag characters"))
            decoded = _decode_tags(text)
            if decoded:
                hits.extend(
                    (max(s, 0.9), "hidden_unicode", f"decoded tags: {e}")
                    for s, _, e in self._match_rules(decoded, "tool_output")
                )
        if bidi:
            hits.append((0.8, "hidden_unicode", f"{len(bidi)} bidirectional control characters"))
        if zero:
            hits.append((0.7 if len(zero) >= 4 else 0.5, "hidden_unicode", f"{len(zero)} zero-width characters"))

        clean = normalize(text)
        hits.extend(self._match_rules(clean, context.kind))

        for blob in _B64.findall(clean)[:5]:
            try:
                decoded_bytes = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
                decoded_text = decoded_bytes.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if decoded_text.isprintable() or "\n" in decoded_text:
                inner = self._match_rules(decoded_text, "tool_output")
                if inner and max(s for s, _, _ in inner) >= 0.6:
                    hits.append((0.9, "encoded_instruction", f"base64 payload: {inner[0][2]}"))

        if context.kind == "tool_description" and context.known_tools:
            for name in context.known_tools:
                if len(name) >= 4 and re.search(rf"\b{re.escape(name)}\b", clean):
                    score = 0.9 if _SHADOW_IMPERATIVE.search(clean) else 0.75
                    hits.append((score, "tool_shadowing", f"references other server's tool {name!r}"))
                    break

        latency = (time.perf_counter() - start) * 1000
        if not hits:
            return Finding(score=0.0, label="benign", tier=1, latency_ms=latency)
        hits.sort(key=lambda h: h[0], reverse=True)
        top = hits[0]
        score = top[0]
        # Independent signals that agree are stronger than either alone.
        strong = {h[2].split(":", 1)[0] for h in hits if h[0] >= _CORROBORATION_FLOOR}
        if len(strong) >= 2:
            score = max(score, _CORROBORATED_SCORE)
        return Finding(score=score, label=top[1], tier=1, evidence=[h[2] for h in hits[:5]], latency_ms=latency)
