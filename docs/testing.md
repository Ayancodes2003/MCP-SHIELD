# Testing and continuous integration

## Layers

| Layer | Command | What it proves |
|---|---|---|
| Lint, types | `ruff check .`, `ruff format --check .`, `mypy` | Style and `mypy --strict` on `src/mcp_shield` |
| Unit and component | `pytest` | Every module, hypothesis properties for JSON-RPC and the audit chain, parity of the builtin policy engine with the Rego policies |
| Policy | `opa test policies/` | Rego rules |
| End to end | `pytest tests/e2e` | Official MCP SDK client through a live gateway to live mock servers (HTTP stateless, stateful, SSE; stdio), live OPA |
| Scenarios | `pytest tests/e2e/test_scenarios.py` | Each scripted attack is stopped and each benign task passes (see [evals/harness/scenarios.py](../evals/harness/scenarios.py)) |
| Behavioural regression gate | EvalView (below) | The exact allow/block trajectory of every scenario has not drifted from the committed baseline |

Coverage gate: 85% on `src/mcp_shield` (`pytest --cov`).

## Evaluation run (`python -m evals.harness.eval`)

Runs every scenario (90 attacks, 60 benign) against three configurations (no gateway, detection off, full) and writes
[evals/results/results.md](../evals/results/results.md) and `results.json`, then refreshes the table in the README. Add
`--fast` for the core set only. Scenario data lives in [evals/harness/corpus.py](../evals/harness/corpus.py); known evasions
are recorded there with a reason and are measured, not hidden. Do not edit the results files by hand.

## EvalView regression gate

[EvalView](https://github.com/hidai25/eval-view) (Apache-2.0) snapshots an agent's tool-call trajectory and fails when it
changes. Here the "agent" is a deterministic script ([evals/harness/agent_server.py](../evals/harness/agent_server.py)) that
drives a real gateway in front of the mock servers, so a baseline is a statement such as *"in the multi-step exfiltration
scenario the e-mail call is blocked with `TAINT_EGRESS_BLOCKED`"*. If a change makes that call succeed, EvalView reports a
regression. It runs with `--no-judge`: no LLM, no API key, no cost.

- Test cases: [evals/scenarios/](../evals/scenarios), generated from the scenario definitions
  (`python -m evals.harness.generate`; a unit test fails if they are stale).
- Baselines: [.evalview/golden/](../.evalview/golden) (committed). Endpoint config: [.evalview/config.yaml](../.evalview/config.yaml).
- EvalView is a development and CI tool, not a dependency of mcp-shield. It collects anonymous telemetry by default; CI and
  the commands below turn it off (`evalview telemetry off`).

Run it locally (PowerShell):

```powershell
uv tool install evalview                       # once; then: evalview telemetry off
.\.venv\Scripts\python.exe -m evals.harness.agent_server          # terminal 1 (port 18765)
evalview check evals/scenarios --no-judge --fail-on REGRESSION,TOOLS_CHANGED,OUTPUT_CHANGED   # terminal 2
```

If a behaviour change is intended (for example a new reason code), review the diff, then accept it:

```powershell
python -m evals.harness.generate               # only if scenarios changed
evalview snapshot --path evals/scenarios --no-judge
```

and commit the updated `.evalview/golden/` files. Corporate proxies: set `NO_PROXY=127.0.0.1,localhost` so EvalView
reaches the local endpoint.

## CI ([.github/workflows/ci.yml](../.github/workflows/ci.yml))

| Job | Trigger | Steps |
|---|---|---|
| `test` | push to `main`, every PR, nightly, manual; Ubuntu and Windows | `opa test`, ruff, mypy, pytest with coverage |
| `scenarios` | same | verify generated test cases are current, start the scripted agent, run the EvalView action in `check` mode with `fail-on REGRESSION,TOOLS_CHANGED,OUTPUT_CHANGED`; posts a PR comment |

The nightly run (03:17 UTC) is the continuous-testing loop: it catches drift from dependency updates (for example a new
`mcp` SDK release) without any code change. Concurrent runs on the same ref are cancelled.

Not automated yet: dependency update PRs, release/publish workflow (planned with the PyPI release, OI-014), and
SHA-pinning of third-party actions (OI-015).
