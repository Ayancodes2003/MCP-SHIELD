"""Gateway core: request routing and the tools/list and tools/call security pipelines."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from jsonschema import validators
from jsonschema.exceptions import SchemaError
from sqlalchemy import Engine

from mcp_shield import __version__
from mcp_shield.approvals.service import ApprovalService, arguments_hash
from mcp_shield.audit.writer import AuditEntry, AuditWriter
from mcp_shield.auth.identity import AgentIdentity, build_identity
from mcp_shield.auth.oidc import OidcAuthenticator
from mcp_shield.auth.tokens import Authenticator, StaticTokenAuthenticator
from mcp_shield.config import GatewayConfig
from mcp_shield.db import make_engine
from mcp_shield.detection.judge_factory import build_judge
from mcp_shield.detection.pipeline import DetectionPipeline
from mcp_shield.detection.schemas import DetectionContext, DetectionResult
from mcp_shield.detection.tier2_classifier import build_tier2
from mcp_shield.dlp.redact import DlpEngine
from mcp_shield.policy.agents import AgentsFile, load_agents, to_policy_data
from mcp_shield.policy.builtin import BuiltinPolicyEngine
from mcp_shield.policy.decision import PolicyDecision, PolicyEngine, PolicyError
from mcp_shield.policy.input_builder import build_input
from mcp_shield.policy.opa_client import OpaClient
from mcp_shield.proxy import jsonrpc
from mcp_shield.proxy.jsonrpc import JsonRpcMessage
from mcp_shield.proxy.session import DEFAULT_SESSION_KEY, RequestMeta
from mcp_shield.proxy.transport_http import HttpUpstream
from mcp_shield.proxy.transport_stdio import StdioUpstream
from mcp_shield.proxy.upstream import Upstream, UpstreamError, UpstreamResult
from mcp_shield.ratelimit.limiter import RateLimiter, RedisRateLimiter, build_rate_limiter
from mcp_shield.registry.models import RiskInfo, ToolPin, tool_hash
from mcp_shield.registry.tool_registry import ToolRegistry
from mcp_shield.taint.labels import ToolLabels
from mcp_shield.taint.tracker import SessionState, build_taint_tracker
from mcp_shield.telemetry.metrics import MetricsRegistry
from mcp_shield.telemetry.otel import build_tracer, start_span

log = logging.getLogger(__name__)

_PROTOCOL_VERSION = "2025-06-18"
_HIDDEN_CAPABILITIES = ("resources", "prompts", "completions")
_MAX_PAGES = 20
_MAX_SESSION_OWNERS = 50_000
_APPROVAL_RETRY_S = 60


@dataclass
class RouterResult:
    """What the HTTP layer should send back."""

    status: int = 200
    messages: list[dict[str, Any]] = field(default_factory=list)
    session_id: str | None = None


def _strings(value: Any, skip_binary: bool = True) -> list[str]:
    """All string leaves of a JSON value (binary `data` of image/audio blocks excluded)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, skip_binary)]
    if isinstance(value, dict):
        binary = skip_binary and value.get("type") in ("image", "audio")
        return [s for k, v in value.items() if not (binary and k == "data") for s in _strings(v, skip_binary)]
    return []


def _tool_text(tool: dict[str, Any]) -> str:
    """Description, title and every string in the input schema, for detection."""
    parts = [str(tool.get("name", "")), str(tool.get("title") or ""), str(tool.get("description") or "")]
    parts.extend(_strings(tool.get("inputSchema")))
    parts.extend(_strings(tool.get("annotations")))
    return "\n".join(p for p in parts if p)


def _final_response(messages: list[dict[str, Any]], request_id: Any) -> dict[str, Any] | None:
    for m in messages:
        if "method" not in m and m.get("id") == request_id:
            return m
    return None


class Gateway:
    """Holds all security components and routes MCP messages through them."""

    def __init__(
        self,
        cfg: GatewayConfig,
        *,
        engine: Engine | None = None,
        upstreams: dict[str, Upstream] | None = None,
        authenticator: Authenticator | None = None,
        policy: PolicyEngine | None = None,
        detection: DetectionPipeline | None = None,
        agents: AgentsFile | None = None,
        labels: ToolLabels | None = None,
    ) -> None:
        self.cfg = cfg
        self.engine = engine or make_engine(cfg.database_url)
        self.agents = agents if agents is not None else load_agents(cfg.resolve(cfg.agents_file))
        self.labels = labels if labels is not None else ToolLabels.load(cfg.resolve(cfg.tool_labels_file))
        self.registry = ToolRegistry(self.engine)
        self.audit = AuditWriter(self.engine)
        self.approvals = ApprovalService(self.engine, cfg.approvals)
        self.policy_data = to_policy_data(self.agents, cfg.detection.warn_threshold, cfg.detection.block_threshold)
        self.policy: PolicyEngine = policy or self._build_policy()
        self.detection = detection or DetectionPipeline(
            cfg.detection,
            tier2=build_tier2(cfg.detection.tier2, cfg.detection.max_scan_chars),
            judge=build_judge(cfg.detection.tier3),
        )
        self.dlp = DlpEngine(cfg.dlp.overrides)
        self.limiter: RateLimiter | RedisRateLimiter = build_rate_limiter(cfg.rate_limit, cfg.redis_url)
        self.taint = build_taint_tracker(cfg.taint, cfg.redis_url)
        self.metrics = MetricsRegistry()
        self.tracer = build_tracer(cfg.telemetry)
        self._auth_audit_stamps: list[float] = []
        self.authenticator = authenticator or self._build_authenticator()
        self.upstreams: dict[str, Upstream] = upstreams if upstreams is not None else self._build_upstreams()
        self._control_sid: dict[str, str | None] = {}
        self._control_ready: set[str] = set()
        self._control_gen: dict[str, Any] = {}
        self._init_results: dict[str, dict[str, Any]] = {}
        self._control_lock = asyncio.Lock()
        self._live_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._session_owners: dict[tuple[str, str], str] = {}

    # ---- construction helpers -------------------------------------------------

    def _build_policy(self) -> PolicyEngine:
        if self.cfg.policy.backend == "opa":
            return OpaClient(self.cfg.policy)
        return BuiltinPolicyEngine(self.policy_data)

    def _build_authenticator(self) -> Authenticator:
        auth = self.cfg.auth
        if auth.mode == "oidc":
            if auth.oidc is None:
                raise ValueError("auth.mode is 'oidc' but auth.oidc is not configured")
            return OidcAuthenticator(auth.oidc)
        return StaticTokenAuthenticator(auth.tokens)

    def _build_upstreams(self) -> dict[str, Upstream]:
        out: dict[str, Upstream] = {}
        for alias, scfg in self.cfg.servers.items():
            if scfg.url:
                out[alias] = HttpUpstream(
                    scfg,
                    timeout_s=self.cfg.limits.upstream_timeout_s,
                    max_response_bytes=self.cfg.limits.max_response_bytes,
                )
            else:
                out[alias] = StdioUpstream(
                    scfg,
                    timeout_s=self.cfg.limits.upstream_timeout_s,
                    max_line_bytes=self.cfg.limits.max_response_bytes,
                )
        return out

    async def start(self, attempts: int = 15, delay_s: float = 1.0) -> None:
        """Push policy data to OPA when that backend is in use (retrying while the sidecar starts)."""
        if not isinstance(self.policy, OpaClient):
            return
        for attempt in range(1, attempts + 1):
            try:
                await self.policy.load_data(self.policy_data)
                return
            except PolicyError as exc:
                if attempt == attempts:
                    raise
                log.warning("OPA not ready (%s); retrying (%d/%d)", exc, attempt, attempts)
                await asyncio.sleep(delay_s)

    async def aclose(self) -> None:
        for up in self.upstreams.values():
            await up.aclose()
        closer = getattr(self.policy, "aclose", None)
        if closer:
            await closer()
        closer = getattr(self.authenticator, "aclose", None)
        if closer:
            await closer()

    # ---- auth -----------------------------------------------------------------

    async def authenticate(self, token: str) -> AgentIdentity:
        """Validate a bearer token and build the agent identity."""
        result = await self.authenticator.authenticate(token)
        return build_identity(result.agent_id, result.roles, self.agents)

    async def audit_auth_failure(self, reason: str) -> None:
        now = time.monotonic()
        self._auth_audit_stamps = [t for t in self._auth_audit_stamps if now - t < 60.0]
        if len(self._auth_audit_stamps) >= 20:
            return
        self._auth_audit_stamps.append(now)
        await self._audit(AuditEntry(decision="deny", reason_codes=["AUTH_FAILED"], detection={"detail": reason}))

    # ---- audit ----------------------------------------------------------------

    async def _audit(self, entry: AuditEntry) -> None:
        await asyncio.to_thread(self.audit.append, entry)

    # ---- upstream control session ----------------------------------------------

    async def _ensure_control(self, alias: str) -> None:
        """Initialize the gateway's own upstream session once (and again after a stdio restart)."""
        up = self.upstreams[alias]
        generation = getattr(up, "generation", None)
        async with self._control_lock:
            if alias in self._control_ready and self._control_gen.get(alias) == generation:
                return
            self._control_ready.discard(alias)
            init = {
                "jsonrpc": "2.0",
                "id": "shield-init",
                "method": "initialize",
                "params": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-shield", "version": __version__},
                },
            }
            res = await up.send(init)
            resp = _final_response(res.messages, "shield-init")
            if resp is None or "result" not in resp:
                raise UpstreamError("upstream initialize failed")
            self._init_results[alias] = resp["result"]
            self._control_sid[alias] = res.session_id
            await up.send({"jsonrpc": "2.0", "method": "notifications/initialized"}, res.session_id)
            self._control_gen[alias] = getattr(up, "generation", None)
            self._control_ready.add(alias)

    async def _control_request(self, alias: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Gateway-originated request on its own upstream session (used to verify tool definitions)."""
        up = self.upstreams[alias]
        for _attempt in range(2):
            await self._ensure_control(alias)
            msg: dict[str, Any] = {"jsonrpc": "2.0", "id": f"shield-{method}", "method": method}
            if params:
                msg["params"] = params
            res = await up.send(msg, self._control_sid.get(alias))
            resp = _final_response(res.messages, msg["id"])
            if resp is not None and "result" in resp:
                result: dict[str, Any] = resp["result"]
                return result
            self._control_ready.discard(alias)  # session may have expired; re-initialize once
        raise UpstreamError(f"upstream {method} failed")

    async def _fetch_tools(self, alias: str) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(_MAX_PAGES):
            result = await self._control_request(alias, "tools/list", {"cursor": cursor} if cursor else None)
            tools.extend(t for t in result.get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    # ---- registry -------------------------------------------------------------

    async def _observe(self, alias: str, tools: list[dict[str, Any]]) -> dict[str, ToolPin]:
        """Detect on, pin and audit every tool definition; returns pins by tool name."""
        known = frozenset(p.tool for p in await asyncio.to_thread(self.registry.list) if p.server != alias)
        pins: dict[str, ToolPin] = {}
        for tool in tools:
            ctx = DetectionContext(kind="tool_description", server=alias, tool=tool["name"], known_tools=known)
            det = await self.detection.analyze(_tool_text(tool), ctx)
            risk = RiskInfo(
                score=det.max_score,
                labels=det.labels,
                evidence=[e for f in det.findings for e in f.evidence][:10],
            )
            pin, event = await asyncio.to_thread(self.registry.observe, alias, tool, risk)
            pins[tool["name"]] = pin
            if event is not None:
                codes = [event.kind] + (
                    ["TOOL_DESCRIPTION_FLAGGED"] if risk.score >= self.cfg.detection.warn_threshold else []
                )
                await self._audit(
                    AuditEntry(
                        server=alias,
                        tool=tool["name"],
                        decision="deny" if event.kind == "RUG_PULL_SUSPECTED" else "pending",
                        reason_codes=codes,
                        detection={**det.summary(), "diff": event.diff[:2000]},
                    )
                )
                log.warning("registry event %s for %s.%s", event.kind, alias, tool["name"])
        return pins

    async def _live_tools(self, alias: str) -> list[dict[str, Any]]:
        ttl = self.cfg.registry.tools_ttl_s
        cached = self._live_cache.get(alias)
        if ttl > 0 and cached and time.monotonic() - cached[0] < ttl:
            return cached[1]
        tools = await self._fetch_tools(alias)
        await self._observe(alias, tools)
        self._live_cache[alias] = (time.monotonic(), tools)
        return tools

    def _agent_allows(self, identity: AgentIdentity, alias: str, tool: str) -> bool:
        spec = self.agents.agents.get(identity.agent_id)
        return bool(spec and alias in spec.servers and tool in spec.servers[alias].tools)

    async def discover(self, alias: str) -> list[ToolPin]:
        """Fetch and pin an upstream's tools (CLI `pin scan`); new tools stay pending."""
        tools = await self._fetch_tools(alias)
        pins = await self._observe(alias, tools)
        return list(pins.values())

    # ---- routing --------------------------------------------------------------

    def _error(self, msg: JsonRpcMessage, code: int, text: str, data: Any = None, status: int = 200) -> RouterResult:
        return RouterResult(status=status, messages=[jsonrpc.error_response(msg.id, code, text, data)])

    def _bind_session(self, alias: str, sid: str | None, agent_id: str) -> bool:
        """Remember which agent owns an upstream session id; False if another agent already owns it."""
        if not sid:
            return True
        owner = self._session_owners.setdefault((alias, sid), agent_id)
        if len(self._session_owners) > _MAX_SESSION_OWNERS:
            self._session_owners.pop(next(iter(self._session_owners)))
        return owner == agent_id

    async def handle(self, identity: AgentIdentity, alias: str, msg: JsonRpcMessage, meta: RequestMeta) -> RouterResult:
        """Route one authenticated client message."""
        if alias not in identity.allowed_servers:
            await self._audit(
                AuditEntry(
                    tenant=identity.tenant,
                    agent_id=identity.agent_id,
                    server=alias,
                    tool=msg.method or "-",
                    decision="deny",
                    reason_codes=["SERVER_NOT_ALLOWED"],
                )
            )
            return self._error(msg, jsonrpc.POLICY_DENIED, "Server not allowed for this agent", status=403)
        if meta.session_id and not self._bind_session(alias, meta.session_id, identity.agent_id):
            await self._audit(
                AuditEntry(
                    tenant=identity.tenant,
                    agent_id=identity.agent_id,
                    server=alias,
                    decision="deny",
                    reason_codes=["SESSION_OWNER_MISMATCH"],
                )
            )
            return self._error(msg, jsonrpc.POLICY_DENIED, "Session belongs to another agent", status=403)
        if msg.is_response:
            return self._error(msg, jsonrpc.INVALID_REQUEST, "Client responses are not supported", status=400)

        method = msg.method or ""
        try:
            if method == "tools/list":
                return await self._tools_list(identity, alias, msg, meta)
            if method == "tools/call":
                return await self._tools_call(identity, alias, msg, meta)
            if method in ("initialize", "ping") or method.startswith("notifications/"):
                return await self._passthrough(identity, alias, msg, meta)
        except UpstreamError as exc:
            log.warning("upstream error for %s: %s", alias, exc)
            await self._audit(
                AuditEntry(
                    tenant=identity.tenant,
                    agent_id=identity.agent_id,
                    server=alias,
                    tool=method,
                    decision="error",
                    reason_codes=["UPSTREAM_ERROR"],
                )
            )
            return self._error(msg, jsonrpc.INTERNAL_ERROR, "Upstream unavailable", status=502)
        await self._audit(
            AuditEntry(
                tenant=identity.tenant,
                agent_id=identity.agent_id,
                server=alias,
                tool=method,
                decision="deny",
                reason_codes=["METHOD_NOT_SUPPORTED"],
            )
        )
        return self._error(msg, jsonrpc.METHOD_NOT_FOUND, f"Method not supported by mcp-shield: {method}")

    def _taint_key(self, meta: RequestMeta) -> str:
        if self.cfg.taint.session_scope == "client_header":
            return meta.session_key
        return DEFAULT_SESSION_KEY

    def _raw(self, msg: JsonRpcMessage) -> dict[str, Any]:
        return msg.model_dump(exclude_unset=True, exclude_none=False)

    async def _passthrough(
        self, identity: AgentIdentity, alias: str, msg: JsonRpcMessage, meta: RequestMeta
    ) -> RouterResult:
        up = self.upstreams[alias]
        if getattr(up, "shared_session", False):
            # One child process serves every client: the gateway initializes it once and answers clients itself.
            if msg.method == "initialize":
                await self._ensure_control(alias)
                init_result = dict(self._init_results[alias])
                shared_caps = dict(init_result.get("capabilities", {}))
                for key in _HIDDEN_CAPABILITIES:
                    shared_caps.pop(key, None)
                out = {**init_result, "capabilities": shared_caps}
                return RouterResult(messages=[jsonrpc.result_response(msg.id, out)])
            if msg.method == "notifications/initialized":
                return RouterResult(status=202)
            await self._ensure_control(alias)
        res = await up.send(self._raw(msg), meta.session_id, meta.protocol_version)
        if msg.method == "initialize":
            if res.session_id:
                self._bind_session(alias, res.session_id, identity.agent_id)
            for m in res.messages:
                caps = m.get("result", {}).get("capabilities") if isinstance(m.get("result"), dict) else None
                if isinstance(caps, dict):
                    for key in _HIDDEN_CAPABILITIES:
                        caps.pop(key, None)
        return self._relay(res)

    @staticmethod
    def _relay(res: UpstreamResult) -> RouterResult:
        return RouterResult(status=res.status, messages=res.messages, session_id=res.session_id)

    # ---- tools/list -----------------------------------------------------------

    async def _tools_list(
        self, identity: AgentIdentity, alias: str, msg: JsonRpcMessage, meta: RequestMeta
    ) -> RouterResult:
        if getattr(self.upstreams[alias], "shared_session", False):
            await self._ensure_control(alias)
        res = await self.upstreams[alias].send(self._raw(msg), meta.session_id, meta.protocol_version)
        resp = _final_response(res.messages, msg.id)
        if resp is None or not isinstance(resp.get("result"), dict):
            return self._relay(res)
        tools = [t for t in resp["result"].get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str)]
        pins = await self._observe(alias, tools)
        visible = [
            t
            for t in tools
            if pins[t["name"]].callable_with(tool_hash(t)) and self._agent_allows(identity, alias, t["name"])
        ]
        resp["result"]["tools"] = visible
        await self._audit(
            AuditEntry(
                tenant=identity.tenant,
                agent_id=identity.agent_id,
                server=alias,
                tool="tools/list",
                decision="allow",
                detection={"listed": len(tools), "visible": len(visible)},
            )
        )
        return RouterResult(status=res.status, messages=[resp], session_id=res.session_id)

    # ---- tools/call -----------------------------------------------------------

    async def _tools_call(
        self, identity: AgentIdentity, alias: str, msg: JsonRpcMessage, meta: RequestMeta
    ) -> RouterResult:
        params = msg.params or {}
        name = params.get("name")
        args = params.get("arguments", {})
        timings: dict[str, float] = {}
        started = time.perf_counter()

        def mark(stage: str, t0: float) -> None:
            timings[stage] = round((time.perf_counter() - t0) * 1000, 3)

        state = self.taint.session(identity.agent_id, self._taint_key(meta))

        async def finish(
            decision: str,
            codes: list[str],
            detection: dict[str, Any] | None = None,
            rpc: tuple[int, str, Any] | None = None,
            tool_name: str = "-",
        ) -> RouterResult | None:
            elapsed_s = time.perf_counter() - started
            timings["total"] = round(elapsed_s * 1000, 3)
            self.metrics.record_request(decision, f"{alias}.{tool_name}", elapsed_s)
            if "RUG_PULL_SUSPECTED" in codes:
                self.metrics.inc_rug_pull()
            if any(c.startswith("TAINT_") for c in codes):
                self.metrics.inc_taint_block()
            summary = {**(detection or {}), "timings_ms": timings}
            with start_span(self.tracer, "tools.call", server=alias, tool=tool_name, decision=decision):
                await self._audit(
                    AuditEntry(
                        tenant=identity.tenant,
                        agent_id=identity.agent_id,
                        session_id=f"{state.key}",
                        server=alias,
                        tool=tool_name,
                        decision=decision,
                        reason_codes=codes,
                        detection=summary,
                        arguments=args if isinstance(args, dict) else None,
                    )
                )
            if rpc is None:
                return None
            return self._error(msg, rpc[0], rpc[1], rpc[2])

        if not isinstance(name, str) or not name or not isinstance(args, dict):
            out = await finish(
                "deny", ["INVALID_PARAMS"], rpc=(jsonrpc.INVALID_PARAMS, "Invalid tools/call params", None)
            )
            assert out is not None
            return out
        labels = self.labels.labels(alias, name)
        read_only = self.labels.is_read_only(alias, name)

        async def deny(
            codes: list[str], text: str, det: dict[str, Any] | None = None, data: Any = None
        ) -> RouterResult:
            self.taint.record_call(state, alias, name, labels, None, "deny")
            payload: dict[str, Any] = {"reasons": codes}
            if data:
                payload.update(data)
            out = await finish("deny", codes, det, (jsonrpc.POLICY_DENIED, text, payload), name)
            assert out is not None
            return out

        # (a) registry: tool must be pinned, approved, and unchanged
        t0 = time.perf_counter()
        live = await self._live_tools(alias)
        tool_def = next((t for t in live if t["name"] == name), None)
        pin = await asyncio.to_thread(self.registry.get, alias, name)
        mark("registry", t0)
        if tool_def is None or pin is None:
            return await deny(["TOOL_UNKNOWN"], "Unknown tool")
        if not pin.callable_with(tool_hash(tool_def)):
            code = "RUG_PULL_SUSPECTED" if pin.rug_pull else "TOOL_NOT_APPROVED"
            return await deny([code], f"Tool is not approved ({code}); an administrator must review it")

        # (b) arguments against the tool's JSON Schema
        t0 = time.perf_counter()
        schema_error = self._validate_arguments(tool_def.get("inputSchema"), args)
        mark("schema", t0)
        if schema_error:
            return await deny([schema_error[0]], f"Invalid arguments: {schema_error[1]}")

        # (c) rate limit
        t0 = time.perf_counter()
        rate = self.limiter.check(identity.agent_id, alias, name)
        mark("rate_limit", t0)
        if not rate.allowed:
            self.taint.record_call(state, alias, name, labels, None, "deny")
            out = await finish(
                "deny",
                ["RATE_LIMITED"],
                None,
                (
                    jsonrpc.RATE_LIMITED,
                    "Rate limit exceeded",
                    {"reasons": ["RATE_LIMITED"], "retry_after_s": rate.retry_after_s, "scope": rate.scope},
                ),
                name,
            )
            assert out is not None
            return out

        # (d) DLP on arguments
        t0 = time.perf_counter()
        dlp_in = self.dlp.apply(args, "request")
        mark("dlp", t0)
        if dlp_in.blocked:
            return await deny(
                ["DLP_BLOCKED"], "Arguments contain sensitive data", data={"kinds": sorted(set(dlp_in.blocked))}
            )
        forward_args: dict[str, Any] = dlp_in.value

        # detection over argument text
        arg_text = "\n".join(_strings(forward_args))
        t0 = time.perf_counter()
        ctx = DetectionContext(kind="tool_arguments", server=alias, tool=name)
        det_in = await self.detection.analyze(arg_text, ctx, read_only) if arg_text else DetectionResult()
        mark("detection", t0)

        # (e) policy
        t0 = time.perf_counter()
        derived = self.taint.derived_from_private(state, arg_text) if arg_text else False
        policy_input = build_input(
            identity=identity,
            server=alias,
            tool=name,
            arguments=forward_args,
            labels=labels,
            detection=det_in.summary() | {"max_score": det_in.max_score},
            taint=sorted(state.labels),
            call_count=state.call_count,
            data_derived_from_private=derived,
        )
        try:
            decision: PolicyDecision = await self.policy.evaluate(policy_input)
        except PolicyError as exc:
            log.error("policy backend failure, failing closed: %s", exc)
            return await deny(["POLICY_ERROR_FAIL_CLOSED"], "Policy evaluation failed; call blocked")
        mark("policy", t0)
        det_summary = det_in.summary() | {"derived_from_private": derived, "taint": sorted(state.labels)}
        reasons = [r.model_dump() for r in decision.reasons]
        if decision.decision == "deny":
            return await deny(
                decision.codes,
                "Blocked by mcp-shield policy: " + ", ".join(decision.codes),
                det_summary,
                {"reasons": reasons},
            )

        # (f) approval: require human sign-off; approved requests are single-use and survive restarts
        if decision.decision == "require_approval":
            args_hash = arguments_hash(forward_args)
            approved = await asyncio.to_thread(
                self.approvals.consume_approved, identity.agent_id, alias, name, args_hash
            )
            if approved is not None:
                if approved.edited_arguments is not None:
                    schema_err = self._validate_arguments(tool_def.get("inputSchema"), approved.edited_arguments)
                    if schema_err:
                        return await deny([schema_err[0]], f"Invalid edited arguments: {schema_err[1]}")
                    dlp_edited = self.dlp.apply(approved.edited_arguments, "request")
                    if dlp_edited.blocked:
                        return await deny(["DLP_BLOCKED"], "Edited arguments contain sensitive data")
                    forward_args = dlp_edited.value
            else:
                req = await asyncio.to_thread(
                    self.approvals.request_approval,
                    agent_id=identity.agent_id,
                    tenant=identity.tenant,
                    session_id=f"{state.key}",
                    server=alias,
                    tool=name,
                    arguments=forward_args,
                    reason_codes=decision.codes,
                    taint_labels=sorted(state.labels),
                    recent_calls=state.history,
                )
                self.taint.record_call(state, alias, name, labels, None, "require_approval")
                out = await finish(
                    "require_approval",
                    decision.codes,
                    det_summary | {"approval_id": req.id},
                    (
                        jsonrpc.APPROVAL_REQUIRED,
                        "Human approval is required for this call; it was not executed",
                        {
                            "approval_id": req.id,
                            "reasons": reasons,
                            "retry_after_s": self.cfg.approvals.retry_after_s,
                        },
                    ),
                    name,
                )
                assert out is not None
                return out

        # (g) forward upstream
        t0 = time.perf_counter()
        raw = self._raw(msg)
        raw["params"] = {**params, "arguments": forward_args}
        res = await self.upstreams[alias].send(raw, meta.session_id, meta.protocol_version)
        mark("upstream", t0)
        resp = _final_response(res.messages, msg.id)
        if resp is None:
            return await deny(["UPSTREAM_NO_RESPONSE"], "Upstream returned no response")
        if "error" in resp or not isinstance(resp.get("result"), dict):
            self.taint.record_call(state, alias, name, labels, None, "allow")
            await finish("allow", ["UPSTREAM_ERROR_RESPONSE"], det_summary, None, name)
            return RouterResult(status=res.status, messages=[resp], session_id=res.session_id)

        # (h) response scan: DLP, detection, taint update
        t0 = time.perf_counter()
        result = resp["result"]
        out_text = "\n".join(_strings(result))
        dlp_out = self.dlp.apply(result, "response")
        if dlp_out.blocked:
            mark("response_scan", t0)
            return await deny(["RESPONSE_DLP_BLOCKED"], "Tool output contains sensitive data", det_summary)
        det_out = await self.detection.analyze(
            out_text, DetectionContext(kind="tool_output", server=alias, tool=name), read_only
        )
        mark("response_scan", t0)
        out_summary = det_summary | {"output": det_out.summary()}
        if det_out.max_score >= self.cfg.detection.block_threshold:
            state.labels.add("untrusted_content")
            code = (
                "DETECTOR_ERROR_FAIL_CLOSED" if det_out.fail_decision == "fail_closed" else "OUTPUT_INJECTION_BLOCKED"
            )
            return await deny([code], "Tool output blocked: possible prompt injection", out_summary)
        codes: list[str] = []
        if det_out.max_score >= self.cfg.detection.warn_threshold:
            state.labels.add("untrusted_content")
            codes.append("DETECTION_WARN_OUTPUT")
        if dlp_out.redacted:
            codes.append("OUTPUT_REDACTED")
        self.taint.record_call(state, alias, name, labels, out_text, "allow")
        resp["result"] = dlp_out.value
        await finish("allow", codes, out_summary, None, name)
        return RouterResult(status=res.status, messages=[resp], session_id=res.session_id)

    def _validate_arguments(self, schema: Any, args: dict[str, Any]) -> tuple[str, str] | None:
        """Return (reason code, message) if `args` violate the schema or declare unknown parameters."""
        if not isinstance(schema, dict):
            schema = {"type": "object"}
        try:
            cls = validators.validator_for(schema)
            cls.check_schema(schema)
        except SchemaError:
            return ("SCHEMA_INVALID", "tool input schema is invalid")
        for error in cls(schema).iter_errors(args):
            return ("ARGS_SCHEMA_INVALID", error.message[:200])
        if self.cfg.registry.strict_arguments and schema.get("additionalProperties") is not True:
            undeclared = sorted(set(args) - set(schema.get("properties", {})))
            if undeclared:
                return ("ARGS_UNDECLARED", f"undeclared arguments: {', '.join(undeclared[:5])}")
        return None

    def reset_session_state(self) -> None:
        """Drop taint, rate-limit buckets and cached tool lists (pins and the audit log are kept)."""
        self.taint = build_taint_tracker(self.cfg.taint, self.cfg.redis_url)
        self.limiter = build_rate_limiter(self.cfg.rate_limit, self.cfg.redis_url)
        self._live_cache.clear()

    def session_state(self, agent_id: str, key: str) -> SessionState:
        """Current taint state (used by tests and the admin tooling)."""
        return self.taint.session(agent_id, key)
