"""Construct the configured Tier 3 judge."""

from __future__ import annotations

from mcp_shield.config import Tier3Config
from mcp_shield.detection.providers.anthropic import AnthropicProvider
from mcp_shield.detection.providers.base import LlmProvider
from mcp_shield.detection.providers.mock import MockProvider
from mcp_shield.detection.providers.openai_compat import OpenAICompatProvider
from mcp_shield.detection.schemas import Judge
from mcp_shield.detection.tier3_judge import LlmJudge


def build_judge(cfg: Tier3Config) -> Judge | None:
    """Return a judge for the configured provider, or None when Tier 3 is disabled."""
    provider: LlmProvider
    if cfg.provider == "none":
        return None
    if cfg.provider == "mock":
        provider = MockProvider()
    elif cfg.provider == "openai":
        if not cfg.base_url or not cfg.model:
            raise ValueError("detection.tier3: 'base_url' and 'model' are required for provider 'openai'")
        provider = OpenAICompatProvider(
            base_url=cfg.base_url, model=cfg.model, api_key_env=cfg.api_key_env, timeout_s=cfg.timeout_s
        )
    else:
        if not cfg.model:
            raise ValueError("detection.tier3: 'model' is required for provider 'anthropic'")
        provider = AnthropicProvider(
            model=cfg.model,
            api_key_env=cfg.api_key_env or "ANTHROPIC_API_KEY",
            base_url=cfg.base_url,
            timeout_s=cfg.timeout_s,
        )
    return LlmJudge(provider)
