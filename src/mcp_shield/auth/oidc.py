"""OIDC JWT validation with JWKS caching."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import jwt

from mcp_shield.auth.tokens import AuthError, AuthResult
from mcp_shield.config import OidcConfig

_MIN_REFETCH_S = 30.0


class OidcAuthenticator:
    """Validates signature (JWKS), issuer, audience and expiry; extracts agent id and roles."""

    def __init__(self, cfg: OidcConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._cfg = cfg
        self._client = httpx.AsyncClient(timeout=5.0, transport=transport)
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at = 0.0

    async def _refresh(self, force: bool = False) -> None:
        age = time.monotonic() - self._fetched_at
        if not force and self._keys and age < self._cfg.jwks_ttl_s:
            return
        if force and age < _MIN_REFETCH_S and self._keys:
            return
        try:
            resp = await self._client.get(self._cfg.jwks_url)
            resp.raise_for_status()
            jwks = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            raise AuthError("jwks unavailable") from exc
        keys: dict[str, jwt.PyJWK] = {}
        for jwk in jwks.get("keys", []):
            try:
                keys[jwk["kid"]] = jwt.PyJWK(jwk)
            except (KeyError, jwt.PyJWTError):
                continue
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def authenticate(self, token: str) -> AuthResult:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError("malformed token") from exc
        alg = header.get("alg")
        kid = header.get("kid")
        if alg not in self._cfg.algorithms or not isinstance(kid, str):
            raise AuthError("unsupported algorithm or missing kid")
        await self._refresh()
        if kid not in self._keys:
            await self._refresh(force=True)
        key = self._keys.get(kid)
        if key is None:
            raise AuthError("unknown signing key")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key.key,
                algorithms=self._cfg.algorithms,
                audience=self._cfg.audience,
                issuer=self._cfg.issuer,
                options={"require": ["exp", "aud", "iss"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"invalid token: {exc.__class__.__name__}") from exc
        agent_id = claims.get(self._cfg.agent_claim) or claims.get("sub")
        if not isinstance(agent_id, str) or not agent_id:
            raise AuthError("no agent identity claim")
        roles = list(claims.get("roles", [])) + list(claims.get("realm_access", {}).get("roles", []))
        return AuthResult(agent_id=agent_id, roles=[r for r in roles if isinstance(r, str)])

    async def aclose(self) -> None:
        await self._client.aclose()
