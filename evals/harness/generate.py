"""Write EvalView test-case YAML files from the scenario definitions (single source of truth).

Usage: python -m evals.harness.generate   (rewrites evals/scenarios/*.yaml)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from evals.harness.scenarios import CORE, Scenario

SCENARIO_DIR = Path(__file__).resolve().parents[1] / "scenarios"


def render(scenario: Scenario) -> dict[str, Any]:
    """EvalView test case for one scenario: the query is the scenario id."""
    names = [f"{s.server}.{s.tool}" for s in scenario.steps]
    return {
        "name": scenario.id,
        "description": scenario.description,
        "input": {"query": scenario.id},
        "expected": {
            "tools": list(dict.fromkeys(names)),
            "tool_sequence": names,
            "output": {"contains": list(scenario.expect)},
        },
        "thresholds": {"min_score": 50, "max_latency": 60000},
    }


def dump(scenario: Scenario) -> str:
    return yaml.safe_dump(render(scenario), sort_keys=False, width=100)


def main() -> None:
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)
    for scenario in CORE:
        (SCENARIO_DIR / f"{scenario.id}.yaml").write_text(dump(scenario), encoding="utf-8")
    print(f"wrote {len(CORE)} test cases to {SCENARIO_DIR}")


if __name__ == "__main__":
    main()
