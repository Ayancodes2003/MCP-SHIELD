"""LLM provider interface for the Tier 3 judge."""

from __future__ import annotations

from typing import Protocol


class ProviderError(Exception):
    """The LLM provider failed or returned an unusable response."""


class LlmProvider(Protocol):
    """Minimal text-completion interface. Providers never receive tools."""

    async def complete(self, system: str, user: str) -> str:
        """Return the model's raw text response (temperature 0)."""
        ...
