"""OPA REST client (full mode): policies run in an OPA sidecar."""

from __future__ import annotations

from typing import Any

import httpx

from mcp_shield.config import PolicyConfig
from mcp_shield.policy.decision import PolicyDecision, PolicyError, Reason

_RESULT_PATH = "/v1/data/mcp_shield/authz/result"


class OpaClient:
    """Queries an OPA server; any failure raises `PolicyError` so the caller fails closed."""

    def __init__(self, cfg: PolicyConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._client = httpx.AsyncClient(
            base_url=cfg.opa_url, timeout=cfg.opa_timeout_s, transport=transport, trust_env=False
        )

    async def load_data(self, data: dict[str, Any]) -> None:
        """Push compiled agents and thresholds into OPA's data store."""
        try:
            for key, value in data.items():
                resp = await self._client.put(f"/v1/data/{key}", json=value)
                resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise PolicyError(f"could not load policy data into OPA: {exc.__class__.__name__}") from exc

    async def evaluate(self, policy_input: dict[str, Any]) -> PolicyDecision:
        try:
            resp = await self._client.post(_RESULT_PATH, json={"input": policy_input})
            resp.raise_for_status()
            result = resp.json().get("result")
            if not isinstance(result, dict):
                raise PolicyError("OPA returned no result (is the policy loaded?)")
            reasons = [Reason(**r) for r in sorted(result["reasons"], key=lambda r: (r["code"], r["message"]))]
            return PolicyDecision(decision=result["decision"], reasons=reasons)
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            raise PolicyError(f"OPA query failed: {exc.__class__.__name__}") from exc

    async def aclose(self) -> None:
        await self._client.aclose()
