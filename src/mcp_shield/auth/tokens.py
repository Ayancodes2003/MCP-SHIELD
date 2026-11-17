"""Bearer token authenticators."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Protocol

from mcp_shield.config import StaticToken


class AuthError(Exception):
    """Authentication failed; the message is safe to log but not to echo verbatim to clients."""


@dataclass
class AuthResult:
    agent_id: str
    roles: list[str] = field(default_factory=list)


class Authenticator(Protocol):
    async def authenticate(self, token: str) -> AuthResult: ...


def hash_token(token: str) -> str:
    """SHA-256 hex digest used to store static tokens."""
    return hashlib.sha256(token.encode()).hexdigest()


class StaticTokenAuthenticator:
    """Constant-time comparison of the presented token's hash against configured hashes."""

    def __init__(self, tokens: list[StaticToken]) -> None:
        self._tokens = tokens

    async def authenticate(self, token: str) -> AuthResult:
        digest = hash_token(token)
        matched: str | None = None
        for entry in self._tokens:
            if hmac.compare_digest(entry.sha256, digest):
                matched = entry.agent_id
        if matched is None:
            raise AuthError("unknown token")
        return AuthResult(agent_id=matched)
