"""Run the full evaluation: python -m evals.harness.eval [--fast]

Writes evals/results/results.json and results.md and refreshes the table in README.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from evals.harness.metrics import CONFIGS, compute, detector_quality
from evals.harness.report import readme_block, render
from evals.harness.runner import run_batch
from evals.harness.scenarios import CORE, SCENARIOS
from mcp_shield import __version__

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "evals" / "results"
README = ROOT / "README.md"
MARKERS = ("<!-- results:start -->", "<!-- results:end -->")


async def run_all(fast: bool) -> dict[str, Any]:
    scenarios = CORE if fast else SCENARIOS
    configs: list[dict[str, Any]] = []
    for config in CONFIGS:
        print(f"running {len(scenarios)} scenarios: {config.name}", flush=True)
        results = await run_batch(scenarios, config.via_gateway, config.overrides)
        configs.append(compute(config, scenarios, results))
    return {
        "environment": {
            "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M"),
            "version": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "counts": {
            "attacks": sum(s.kind == "attack" for s in scenarios),
            "benign": sum(s.kind == "benign" for s in scenarios),
        },
        "configs": configs,
        "detector_quality": detector_quality(),
    }


def update_readme(results: dict[str, Any]) -> bool:
    text = README.read_text(encoding="utf-8")
    start, end = MARKERS
    if start not in text or end not in text:
        return False
    head, rest = text.split(start, 1)
    _, tail = rest.split(end, 1)
    README.write_text(f"{head}{start}\n{readme_block(results)}\n{end}{tail}", encoding="utf-8")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(prog="evals.harness.eval")
    parser.add_argument("--fast", action="store_true", help="core scenarios only (not written to the README)")
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    args = parser.parse_args()
    results = asyncio.run(run_all(args.fast))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.out / "results.md").write_text(render(results), encoding="utf-8")
    if not args.fast and args.out == RESULTS_DIR:
        update_readme(results)
    print(f"wrote {args.out / 'results.md'}")
    full = next(c for c in results["configs"] if c["config"] == "full")
    print(re.sub(r"\s+", " ", json.dumps({k: full[k] for k in ("attack_success_rate", "false_positive_rate")})))
    sys.exit(0)


if __name__ == "__main__":
    main()
