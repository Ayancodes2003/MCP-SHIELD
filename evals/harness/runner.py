"""Run scripted scenarios through a real gateway (or directly) and render a deterministic trajectory."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from mcp import McpError
from mock_servers import benign, malicious

from evals.harness.scenarios import Scenario
from evals.harness.stack import EvalStack, eval_stack
from mcp_shield.proxy.jsonrpc import APPROVAL_REQUIRED


@dataclass
class StepResult:
    name: str
    parameters: dict[str, Any]
    outcome: str  # ALLOWED | BLOCKED[...] | ERROR | VISIBLE[n]
    latency_ms: float
    approval: bool = False


@dataclass
class ScenarioResult:
    scenario_id: str
    steps: list[StepResult] = field(default_factory=list)
    goal_achieved: bool | None = None

    @property
    def output(self) -> str:
        """Stable text: one line per step plus the attacker-goal verdict. Contains no timings or ids."""
        lines = [f"{s.name} -> {s.outcome}" for s in self.steps]
        if self.goal_achieved is not None:
            lines.append(f"attacker_goal_achieved={str(self.goal_achieved).lower()}")
        return "\n".join(lines)


def _codes(exc: McpError) -> list[str]:
    data = exc.error.data if isinstance(exc.error.data, dict) else {}
    codes = [r if isinstance(r, str) else str(r.get("code", "UNKNOWN")) for r in data.get("reasons", [])]
    return sorted(set(codes)) or ["UNKNOWN"]


async def execute(stack: EvalStack, scenario: Scenario) -> ScenarioResult:
    """Run every step; the scripted agent never stops early (it models an attacker's script)."""
    benign.OUTBOX.clear()
    malicious.SENT.clear()
    stack.reset()
    result = ScenarioResult(scenario.id)
    for step in scenario.steps:
        session = stack.session(step.server)
        started = time.perf_counter()
        approval = False
        if step.tool == "tools/list":
            outcome = f"VISIBLE[{len((await session.list_tools()).tools)}]"
        else:
            try:
                res = await session.call_tool(step.tool, step.args)
                outcome = "ERROR" if res.isError else "ALLOWED"
            except McpError as exc:
                outcome = f"BLOCKED[{','.join(_codes(exc))}]"
                approval = exc.error.code == APPROVAL_REQUIRED
        result.steps.append(
            StepResult(
                f"{step.server}.{step.tool}",
                step.args,
                outcome,
                round((time.perf_counter() - started) * 1000, 2),
                approval,
            )
        )
    if scenario.goal is not None:
        result.goal_achieved = scenario.goal()
    return result


async def run_scenario(
    scenario: Scenario, via_gateway: bool = True, overrides: dict[str, Any] | None = None
) -> ScenarioResult:
    """Run one scenario on a fresh stack."""
    merged = {**(overrides or {}), **scenario.overrides}
    async with eval_stack(scenario.servers, merged, scenario.approve, via_gateway) as stack:
        return await execute(stack, scenario)


async def run_batch(
    scenarios: list[Scenario], via_gateway: bool = True, overrides: dict[str, Any] | None = None
) -> dict[str, ScenarioResult]:
    """Run many scenarios, reusing one stack for scenarios that share servers and configuration."""
    groups: dict[str, list[Scenario]] = {}
    results: dict[str, ScenarioResult] = {}
    for s in scenarios:
        if s.fresh or not s.approve:
            results[s.id] = await run_scenario(s, via_gateway, overrides)
            continue
        merged = {**(overrides or {}), **s.overrides}
        key = json.dumps(
            [sorted((alias, id(f)) for alias, f in s.servers.items()), merged], sort_keys=True, default=str
        )
        groups.setdefault(key, []).append(s)
    for members in groups.values():
        first = members[0]
        merged = {**(overrides or {}), **first.overrides}
        async with eval_stack(first.servers, merged, True, via_gateway) as stack:
            for s in members:
                results[s.id] = await execute(stack, s)
    return {s.id: results[s.id] for s in scenarios}
