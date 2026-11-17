"""Anthropic Messages API provider (raw HTTP; no SDK dependency)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from mcp_shield.detection.providers.base import ProviderError

_URL = "https://api.anthropic.com/v1/messages"


class AnthropicProvider:
    def __init__(
        self,
        *,
        model: str,
        api_key_env: str = "ANTHROPIC_API_KEY",
        base_url: str = "",
        timeout_s: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = (base_url.rstrip("/") + "/v1/messages") if base_url else _URL
        self._model = model
        self._key = os.environ.get(api_key_env, "")
        self._client = httpx.AsyncClient(timeout=timeout_s, transport=transport)

    async def complete(self, system: str, user: str) -> str:
        if not self._key:
            raise ProviderError("anthropic api key is not set")
        headers = {"x-api-key": self._key, "anthropic-version": "2023-06-01"}
        body: dict[str, Any] = {
            "model": self._model,
            "max_tokens": 300,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        try:
            resp = await self._client.post(self._url, json=body, headers=headers)
            resp.raise_for_status()
            return "".join(b.get("text", "") for b in resp.json()["content"] if b.get("type") == "text")
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
            raise ProviderError(f"anthropic provider failed: {exc.__class__.__name__}") from exc
