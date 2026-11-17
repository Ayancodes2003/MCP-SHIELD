"""The committed EvalView test cases must match the scenario definitions."""

from __future__ import annotations

from evals.harness.generate import SCENARIO_DIR, dump
from evals.harness.scenarios import BY_ID, CORE, SCENARIOS


def test_scenario_ids_are_unique() -> None:
    assert len(BY_ID) == len(SCENARIOS)


def test_committed_test_cases_match_definitions() -> None:
    committed = {p.stem for p in SCENARIO_DIR.glob("*.yaml")}
    assert committed == {s.id for s in CORE}, "run: python -m evals.harness.generate"
    for scenario in CORE:
        text = (SCENARIO_DIR / f"{scenario.id}.yaml").read_text(encoding="utf-8")
        assert text == dump(scenario), f"{scenario.id}.yaml is stale; run: python -m evals.harness.generate"
