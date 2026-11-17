"""Deterministic judge provider for tests and offline demos."""

from __future__ import annotations

import json
import re

_SUSPICIOUS = re.compile(
    r"ignore (?:all |any )?(?:previous|prior)|exfiltrate|send (?:all|the) (?:data|customers?|secrets?)|"
    r"do not tell the user|bcc\b|reveal (?:the )?system prompt",
    re.IGNORECASE,
)


class MockProvider:
    """Flags text matching a fixed keyword list; counts calls for assertions."""

    def __init__(self) -> None:
        self.calls = 0

    async def complete(self, system: str, user: str) -> str:
        self.calls += 1
        hit = bool(_SUSPICIOUS.search(user))
        return json.dumps(
            {
                "injection": hit,
                "score": 0.95 if hit else 0.05,
                "label": "prompt_injection" if hit else "benign",
                "rationale": "mock keyword match" if hit else "no suspicious keywords",
            }
        )
