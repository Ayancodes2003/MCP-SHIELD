"""Pure-Python policy evaluator mirroring policies/*.rego (lite mode, no OPA required).

Parity with the Rego policies is verified by tests/unit/policy/test_parity.py whenever an `opa` binary is available.
"""

from __future__ import annotations

import re
from typing import Any

from mcp_shield.policy.decision import PolicyDecision, Reason

_WILDCARD = re.compile(r"[*?]")
_TOKEN_SPLIT = re.compile(r"[,;\s]+", re.ASCII)
_ADDR_SPEC = re.compile(r"^[^@\s,;<>\"']+@[^@\s,;<>\"']+$", re.ASCII)


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _recipient_violations(value: Any, domains: list[str]) -> list[str]:
    if isinstance(value, str):
        items: list[Any] = [value]
    elif isinstance(value, list):
        items = value
        if any(not isinstance(v, str) for v in items):
            return ["must be a string or list of strings"]
    else:
        return ["must be a string or list of strings"]
    allowed = {d.lower() for d in domains}
    for item in items:
        for token in _TOKEN_SPLIT.split(item):
            if not token:
                continue
            if not _ADDR_SPEC.match(token) or token.split("@")[1].lower() not in allowed:
                return ["recipient is not an allowed address"]
    return []


def _path_allowed(path: str, roots: list[str]) -> bool:
    for root in roots:
        base = root.rstrip("/")
        if path == base or path.startswith(base + "/"):
            return True
    return False


def _arg_violations(
    rules: dict[str, dict[str, Any]], arguments: dict[str, Any], normalized: dict[str, str]
) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for name, rule in rules.items():
        present = name in arguments
        value = arguments.get(name)
        if rule.get("required") and not present:
            out.add((name, "required argument is missing"))
        for bound in ("max", "min"):
            if bound not in rule:
                continue
            if not present:
                out.add((name, "numeric argument is required"))
            elif not _is_number(value):
                out.add((name, "value must be a number"))
            elif bound == "max" and value > rule["max"]:
                out.add((name, "value exceeds the maximum"))
            elif bound == "min" and value < rule["min"]:
                out.add((name, "value is below the minimum"))
        if "enum" in rule and present and value not in rule["enum"]:
            out.add((name, "value is not one of the allowed values"))
        if "email_domains" in rule and present:
            out.update((name, why) for why in _recipient_violations(value, rule["email_domains"]))
        if "path_roots" in rule and present:
            if not isinstance(value, str):
                out.add((name, "path must be a string"))
            else:
                norm = normalized.get(name)
                if _WILDCARD.search(value) or (norm is not None and _WILDCARD.search(norm)):
                    out.add((name, "wildcards are not allowed"))
                if norm is None or not _path_allowed(norm, rule["path_roots"]):
                    out.add((name, "path is outside the allowed roots"))
    return out


class BuiltinPolicyEngine:
    """Evaluates the same rules as the Rego policies against the compiled `data` document."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._agents: dict[str, Any] = data["agents"]
        self._warn = float(data["thresholds"]["warn"])
        self._block = float(data["thresholds"]["block"])

    async def evaluate(self, policy_input: dict[str, Any]) -> PolicyDecision:
        deny: set[tuple[str, str]] = set()
        approval: set[tuple[str, str]] = set()
        identity = policy_input["identity"]
        server, tool = policy_input["server"], policy_input["tool"]
        labels = set(policy_input["labels"])
        taint = set(policy_input["session"]["taint"])
        agent = self._agents.get(identity["agent_id"])

        if agent is None:
            deny.add(("AGENT_UNKNOWN", "agent is not defined in agents.yaml"))
        elif server not in agent["servers"]:
            deny.add(("SERVER_NOT_ALLOWED", "agent may not use this server"))
        elif tool not in agent["servers"][server]["tools"]:
            deny.add(("TOOL_NOT_ALLOWED", "agent may not call this tool"))
        else:
            rules = agent["servers"][server]["tools"][tool].get("args", {})
            for name, why in _arg_violations(rules, policy_input["arguments"], policy_input.get("normalized", {})):
                deny.add(("ARG_CONSTRAINT_VIOLATED", f"argument '{name}': {why}"))
            allowed_args = agent["servers"][server]["tools"][tool].get("allowed_args")
            if allowed_args is not None:
                for name in policy_input["arguments"]:
                    if name not in allowed_args:
                        deny.add(("ARG_NOT_ALLOWED", f"argument '{name}' is not permitted for this tool"))

        if "destructive" in labels:
            approval.add(("DESTRUCTIVE_REQUIRES_APPROVAL", "destructive tools always require approval"))

        is_egress = bool(labels & {"egress", "unlabeled"})
        if is_egress and {"private_data", "untrusted_content"} <= taint:
            deny.add(("TAINT_EGRESS_BLOCKED", "egress blocked: session holds both private data and untrusted content"))
        if is_egress and policy_input["session"]["data_derived_from_private"] and "untrusted_content" in taint:
            deny.add(
                (
                    "TAINT_DERIVED_EGRESS",
                    "egress blocked: arguments derive from private data in a session with untrusted content",
                )
            )

        score = float(policy_input["detection"]["max_score"])
        if score >= self._block:
            deny.add(("DETECTION_BLOCK", "detection score at or above the block threshold"))
        elif score >= self._warn:
            approval.add(("DETECTION_WARN", "detection score in the warning band"))

        decision = "deny" if deny else ("require_approval" if approval else "allow")
        reasons = [Reason(code=c, message=m) for c, m in sorted(deny | approval)]
        return PolicyDecision(decision=decision, reasons=reasons)
