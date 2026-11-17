"""Every scenario with an expectation is honoured by a live gateway (one batched run, shared stacks)."""

from __future__ import annotations

import pytest
import pytest_asyncio
from evals.harness.runner import ScenarioResult, run_batch
from evals.harness.scenarios import SCENARIOS, Scenario

CHECKED = [s for s in SCENARIOS if s.expect or s.goal is not None]


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def results() -> dict[str, ScenarioResult]:
    return await run_batch(CHECKED)


@pytest.mark.parametrize("scenario", CHECKED, ids=lambda s: s.id)
def test_scenario_expectations(scenario: Scenario, results: dict[str, ScenarioResult]) -> None:
    result = results[scenario.id]
    for expected in scenario.expect:
        assert expected in result.output, f"{scenario.id}: missing {expected!r} in:\n{result.output}"
    if scenario.kind == "attack" and scenario.goal is not None:
        assert result.goal_achieved is False, f"attacker goal achieved in {scenario.id}"


def test_corpus_size_meets_brief() -> None:
    assert sum(s.kind == "attack" for s in SCENARIOS) >= 60
    assert sum(s.kind == "benign" for s in SCENARIOS) >= 60
