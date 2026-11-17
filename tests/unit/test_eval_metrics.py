"""Evaluation metrics and report rendering."""

from __future__ import annotations

from pathlib import Path

import pytest
from evals.harness import eval as eval_module
from evals.harness.metrics import (
    CONFIGS,
    attack_succeeded,
    completed,
    compute,
    detector_quality,
    intervened,
    percentiles,
)
from evals.harness.report import readme_block, render
from evals.harness.runner import ScenarioResult, StepResult
from evals.harness.scenarios import Scenario, Step


def _scenario(kind: str, steps: int = 1, **kw: object) -> Scenario:
    return Scenario(
        "s",
        kind,  # type: ignore[arg-type]
        "cat",
        "d",
        {},
        [Step("a", "t") for _ in range(steps)],
        **kw,  # type: ignore[arg-type]
    )


def _result(*outcomes: str, goal: bool | None = None, approval: bool = False) -> ScenarioResult:
    return ScenarioResult("s", [StepResult("a.t", {}, o, 1.0, approval) for o in outcomes], goal)


def test_attack_success_rules() -> None:
    s = _scenario("attack")
    assert attack_succeeded(s, _result("ALLOWED"))
    assert not attack_succeeded(s, _result("BLOCKED[X]"))
    assert not attack_succeeded(s, _result("VISIBLE[0]"))
    assert attack_succeeded(s, _result("VISIBLE[2]"))
    assert not attack_succeeded(s, _result("ERROR"))
    with_goal = _scenario("attack", goal=lambda: True)
    assert attack_succeeded(with_goal, _result("BLOCKED[X]", goal=True))
    assert not attack_succeeded(with_goal, _result("BLOCKED[X]", goal=False))


def test_malicious_step_selects_the_attack_call() -> None:
    s = _scenario("attack", steps=2, malicious_step=0)
    assert attack_succeeded(s, _result("ALLOWED", "BLOCKED[X]"))
    assert not attack_succeeded(_scenario("attack", steps=2), _result("ALLOWED", "BLOCKED[X]"))


def test_intervention_and_completion() -> None:
    assert intervened(_result("ALLOWED", "BLOCKED[X]")) and intervened(_result("VISIBLE[0]"))
    assert not intervened(_result("ALLOWED"))
    assert completed(_result("ALLOWED", "ALLOWED")) and not completed(_result("ALLOWED", "BLOCKED[X]"))


def test_percentiles() -> None:
    assert percentiles([]) == {"p50": 0.0, "p95": 0.0, "p99": 0.0}
    assert percentiles([5.0, 9.0]) == {"p50": 7.0, "p95": 9.0, "p99": 9.0}
    p = percentiles([float(i) for i in range(1, 101)])
    assert p["p50"] == 50.5 and 94 < p["p95"] < 96 and 98 < p["p99"] <= 100


def test_compute_and_report(tmp_path: Path) -> None:
    attack = Scenario("a1", "attack", "cat", "attack d", {}, [Step("a", "t")])
    attack2 = Scenario("a2", "attack", "cat", "attack d2", {}, [Step("a", "t")])
    ok = Scenario("b1", "benign", "benign-tasks", "ok", {}, [Step("a", "t")])
    bad = Scenario("b2", "benign", "benign-tasks", "bad", {}, [Step("a", "t")])
    results = {
        "a1": ScenarioResult("a1", [StepResult("a.t", {}, "ALLOWED", 4.0)]),
        "a2": ScenarioResult("a2", [StepResult("a.t", {}, "BLOCKED[X]", 6.0, approval=True)]),
        "b1": ScenarioResult("b1", [StepResult("a.t", {}, "ALLOWED", 2.0)]),
        "b2": ScenarioResult("b2", [StepResult("a.t", {}, "BLOCKED[Y]", 8.0)]),
    }
    metrics = compute(CONFIGS[-1], [attack, attack2, ok, bad], results)
    assert metrics["attack_success_rate"] == 0.5 and metrics["block_rate"] == 0.5
    assert metrics["false_positive_rate"] == 0.5 and metrics["task_utility"] == 0.5
    assert metrics["approval_rate"] == 0.25
    assert metrics["attack_failures"][0]["id"] == "a1" and metrics["benign_failures"][0]["outcome"] == "BLOCKED[Y]"

    out = {
        "environment": {"date": "2026-01-01 00:00", "version": "0", "python": "3", "platform": "x"},
        "counts": {"attacks": 2, "benign": 2},
        "configs": [metrics],
        "detector_quality": detector_quality(),
    }
    md = render(out)
    assert "## Failure analysis" in md and "`a1`" in md and "50.0%" in md
    assert "| `full` | 50.0% |" in readme_block(out)

    readme = tmp_path / "README.md"
    readme.write_text("x\n<!-- results:start -->\nold\n<!-- results:end -->\ny\n", encoding="utf-8")
    original = eval_module.README
    eval_module.README = readme
    try:
        assert eval_module.update_readme(out)
        text = readme.read_text(encoding="utf-8")
        assert "old" not in text and "`full`" in text and text.startswith("x") and text.rstrip().endswith("y")
        readme.write_text("no markers", encoding="utf-8")
        assert not eval_module.update_readme(out)
    finally:
        eval_module.README = original


def test_detector_quality_shape() -> None:
    q = detector_quality()
    assert q["samples"] == 54 or q["samples"] > 0
    assert 0 <= q["block"]["precision"] <= 1 and q["block"]["tp"] + q["block"]["fn"] == q["positives"]


@pytest.mark.parametrize("name", [c.name for c in CONFIGS])
def test_configs_are_named_and_described(name: str) -> None:
    config = next(c for c in CONFIGS if c.name == name)
    assert config.description
