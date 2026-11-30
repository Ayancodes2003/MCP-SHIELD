"""Gateway configuration: YAML file with environment overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

CONFIG_ENV = "MCP_SHIELD_CONFIG"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ServerConfig(_Strict):
    """One upstream MCP server, reachable over Streamable HTTP or spawned over stdio."""

    url: str | None = None
    command: list[str] | None = None
    env: dict[str, str] = Field(default_factory=dict)
    # Env var names holding upstream credentials; injected as headers, never exposed to agents.
    header_env: dict[str, str] = Field(default_factory=dict)
    # Honour HTTP(S)_PROXY from the environment for this upstream (off by default: internal calls go direct).
    use_env_proxy: bool = False

    @model_validator(mode="after")
    def _one_transport(self) -> ServerConfig:
        if bool(self.url) == bool(self.command):
            raise ValueError("exactly one of 'url' or 'command' is required")
        return self


class StaticToken(_Strict):
    """A bearer token (stored as SHA-256 hex) bound to an agent id from agents.yaml."""

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    agent_id: str


class OidcConfig(_Strict):
    issuer: str
    audience: str
    jwks_url: str
    agent_claim: str = "azp"
    jwks_ttl_s: int = 300
    algorithms: list[str] = Field(default_factory=lambda: ["RS256"])


class AuthConfig(_Strict):
    mode: Literal["static", "oidc"] = "static"
    tokens: list[StaticToken] = Field(default_factory=list)
    oidc: OidcConfig | None = None
    authorization_server: str | None = None
    resource_url: str | None = None


class LimitsConfig(_Strict):
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 5_242_880
    upstream_timeout_s: float = 30.0
    allowed_origins: list[str] = Field(default_factory=list)


class Tier2Config(_Strict):
    enabled: bool = False
    model_id: str = "protectai/deberta-v3-base-prompt-injection-v2"
    model_dir: str = ""
    max_length: int = 512
    stride: int = 128
    injection_label_index: int = 1
    intra_op_num_threads: int = 2


class Tier3Config(_Strict):
    provider: Literal["none", "mock", "openai", "anthropic"] = "none"
    model: str = ""
    base_url: str = ""
    api_key_env: str = ""
    timeout_s: float = 10.0
    low: float = 0.4
    high: float = 0.9


class DetectionConfig(_Strict):
    enabled: bool = True
    warn_threshold: float = 0.6
    block_threshold: float = 0.9
    # closed: errors block. open_read_only: errors pass for tools labelled read_only.
    fail_mode: Literal["closed", "open_read_only"] = "closed"
    max_scan_chars: int = 200_000
    cache_size: int = 2048
    tier2: Tier2Config = Field(default_factory=Tier2Config)
    tier3: Tier3Config = Field(default_factory=Tier3Config)


class BucketConfig(_Strict):
    rate_per_s: float = 5.0
    burst: int = 20


class RateLimitConfig(_Strict):
    enabled: bool = True
    per_tool: BucketConfig = Field(default_factory=BucketConfig)
    per_server: BucketConfig = Field(default_factory=lambda: BucketConfig(rate_per_s=20.0, burst=60))


class DlpConfig(_Strict):
    # kind -> {"request": mode, "response": mode}; modes: detect | redact | block
    overrides: dict[str, dict[str, Literal["detect", "redact", "block"]]] = Field(default_factory=dict)


class TaintConfig(_Strict):
    ttl_s: int = 3600
    overlap_threshold: float = 0.2
    max_shingles: int = 100_000
    # agent: one taint state per authenticated agent (a compromised agent cannot reset it by choosing a new
    # session). client_header: honour X-MCP-Shield-Session for isolation between independent tasks.
    session_scope: Literal["agent", "client_header"] = "agent"


class RegistryConfig(_Strict):
    # 0 = verify the live tool list against pins on every tools/call (secure default).
    tools_ttl_s: float = 0.0
    strict_arguments: bool = True


class PolicyConfig(_Strict):
    backend: Literal["builtin", "opa"] = "builtin"
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_s: float = 2.0
    # closed: OPA errors deny. The builtin backend never fails open.
    fail_mode: Literal["closed"] = "closed"


class ApprovalsConfig(_Strict):
    ttl_s: int = 300
    retry_after_s: int = 15
    slack_webhook_url: str = ""


class TelemetryConfig(_Strict):
    enabled: bool = False
    service_name: str = "mcp-shield"
    otlp_endpoint: str = ""


class GatewayConfig(_Strict):
    """Top-level configuration (config/gateway.yaml)."""

    mode: Literal["lite", "full"] = "lite"
    database_url: str = "sqlite:///mcp_shield.db"
    redis_url: str = ""
    agents_file: str = "agents.yaml"
    tool_labels_file: str = "tool_labels.yaml"
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    dlp: DlpConfig = Field(default_factory=DlpConfig)
    taint: TaintConfig = Field(default_factory=TaintConfig)
    registry: RegistryConfig = Field(default_factory=RegistryConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    approvals: ApprovalsConfig = Field(default_factory=ApprovalsConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    base_dir: Path = Field(default=Path("."), exclude=True)

    def resolve(self, name: str) -> Path:
        """Resolve a config-relative file path."""
        path = Path(name)
        return path if path.is_absolute() else self.base_dir / path


def load_config(path: str | Path | None = None) -> GatewayConfig:
    """Load gateway.yaml from `path`, $MCP_SHIELD_CONFIG, or ./config/gateway.yaml.

    `MCP_SHIELD_DATABASE_URL` and `MCP_SHIELD_MODE` override the file.
    """
    chosen = Path(path or os.environ.get(CONFIG_ENV) or "config/gateway.yaml")
    raw: dict[str, Any] = yaml.safe_load(chosen.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{chosen}: top level must be a mapping")
    if url := os.environ.get("MCP_SHIELD_DATABASE_URL"):
        raw["database_url"] = url
    if rurl := os.environ.get("MCP_SHIELD_REDIS_URL"):
        raw["redis_url"] = rurl
    if mode := os.environ.get("MCP_SHIELD_MODE"):
        raw["mode"] = mode
    cfg = GatewayConfig.model_validate(raw)
    cfg.base_dir = chosen.resolve().parent
    return cfg
