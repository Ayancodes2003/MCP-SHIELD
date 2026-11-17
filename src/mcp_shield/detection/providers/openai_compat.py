"""OpenAI-compatible chat completions provider (OpenAI, Ollama, vLLM, ...)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from mcp_shield.detection.providers.base import ProviderError


class OpenAICompatProvider:
    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key_env: str = "",
        timeout_s: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._model = model
        self._key = os.environ.get(api_key_env, "") if api_key_env else ""
        self._client = httpx.AsyncClient(timeout=timeout_s, transport=transport)

    async def complete(self, system: str, user: str) -> str:
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        body: dict[str, Any] = {
            "model": self._model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        try:
            resp = await self._client.post(self._url, json=body, headers=headers)
            resp.raise_for_status()
            return str(resp.json()["choices"][0]["message"]["content"])
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise ProviderError(f"openai-compatible provider failed: {exc.__class__.__name__}") from exc
