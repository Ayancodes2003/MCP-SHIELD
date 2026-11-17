# mcp-shield: Final Outcome and Implementation Plan

Status: approved (lite+full modes, phased releases, `regorus` dependency subject to the M0 spike). Source brief: [project_reference.txt](../../project_reference.txt).

## 1. Final outcome

mcp-shield is published on GitHub as an open-source **security proxy for MCP**, distributed in two forms from one codebase:

| Artifact | Audience | How they use it |
|---|---|---|
| PyPI package `mcp-shield` | Developers, security engineers | `pip install mcp-shield` or `uvx mcp-shield`, then `mcp-shield init && mcp-shield serve` |
| GHCR image `ghcr.io/<owner>/mcp-shield` | Teams deploying it | `docker run`, or as a sidecar/gateway in front of MCP servers |

It is **not** a new protocol. It is a standards-compliant MCP (Streamable HTTP and stdio) man-in-the-middle that existing agents and servers use unchanged by pointing at the gateway URL.

The reference stack (`docker compose`: Postgres, Redis, OPA, Keycloak, OTel, Jaeger, Prometheus, Grafana) is a **demo and reference deployment**, not a requirement for using the tool.

### Two run modes (one codebase)

| | Lite mode (default) | Full mode |
|---|---|---|
| Infra | none | Postgres 16, Redis 7, OPA, Keycloak |
| Storage | SQLite (audit, registry, approvals) | Postgres |
| Rate limit / session | in-memory | Redis |
| Auth | static bearer tokens from config | OIDC JWT (JWKS) |
| Detection | Tier 1, optional Tier 2 (`[ml]`) | Tiers 1-3 |
| Policy | `PolicyEngine` interface; in-process `regorus` evaluating the same Rego files (ADR 003) | OPA sidecar via REST |
| Goal | try it in 5 minutes, small deployments | production-style, brief-complete |

Lite mode is what makes the project usable by "any person". Full mode meets the brief.

### What makes it credible to others
- Reproducible eval harness (`make eval`) with committed results, honest failure analysis.
- Tamper-evident audit log with a verify CLI.
- Threat model and documented limitations.

## 2. Release strategy

| Release | Scope (brief milestones) | Label |
|---|---|---|
| v0.1.0 | M0-M5: proxy, auth, registry, audit, policy, DLP, rate limit, detection, taint; scripted attacks as a small eval | alpha, first public release |
| v0.2.0 | M6-M7: approvals, full eval suite, adapters, ablations | beta |
| v0.3.0 | M8: observability, admin UI | beta |
| v1.0.0 | M9: polish, CI, docs, demo, results in README | stable |

Reason: the brief is large. Publishing a useful, honest core early gets feedback and avoids an all-or-nothing release. Approval of this split is an open item.

## 3. Decisions to record as ADRs

1. 001 Distribution: PyPI package plus GHCR image; compose stack is reference only.
2. 002 Lite mode with storage backend abstraction (SQLite/Postgres, memory/Redis).
3. 003 Policy backend: `PolicyEngine` interface with two backends running the same Rego under `policies/`: OPA REST sidecar (full mode, per the brief) and in-process `regorus` (Rust Rego engine, Python bindings, MIT; lite mode). Rejected: bundling the OPA binary (per-platform wheels, ~60 MB, subprocess management) and a hand-written Python evaluator (policy drift). Gate: an M0 spike must show `regorus` passes the project's Rego tests; if not, fall back to requiring OPA (container or binary) in lite mode and document it. CI runs `opa test` plus a parity test that evaluates the same inputs on both backends. `regorus` is not in brief Section 2, so it needs your approval and a `COMPONENT_REGISTER.md` entry.
4. 004 Optional extras: `[ml]`, `[approvals]`, `[otel]`, `[judge-anthropic]`, `[judge-openai]`, `[train]`; ONNX Runtime at runtime, model pulled on demand with checksum; verify model license.
5. 005 Versioning and release: SemVer, GitHub Actions trusted publishing, TestPyPI first.

## 4. Process alignment with AGENTS.md

- Agents do not commit; they stop at each milestone gate and hand off a summary. The brief's "commit after each milestone" does not apply.
- Each milestone gate: `ruff check .`, `ruff format --check .`, `pytest --cov` (>=85% on `src/mcp_shield/`), plus `opa test policies/` once policies exist.
- New packages beyond brief Section 2 need approval; all are recorded in `COMPONENT_REGISTER.md`.
- Follow-ups go to `OPEN_ITEMS.md` (main branch only). Open items to seed: review model definition, approval authority, release split, lite-mode policy backend, Tier 2 model license.
- Brief typo: Section 4f cites "Section 9" for approvals; it is Section 5.5.

## 5. Milestones and steps

### M0 Foundations
1. Scaffold: `pyproject.toml` (hatchling, Python 3.12, ruff, mypy strict, pytest fail_under 85), `src/mcp_shield/` layout, `Makefile`, `uv.lock`.
2. Create `OPEN_ITEMS.md`, `COMPONENT_REGISTER.md`, `docs/PROGRESS.md`, ADRs 001-005.
3. CI skeleton on Linux and Windows.

### M1 Transparent proxy
4. `proxy/jsonrpc.py`: strict Pydantic models, hypothesis tests. Risk: medium.
5. `proxy/transport_http.py`: `POST /mcp/{alias}`, size and timeout limits, streaming and session ID handling. Risk: high; test against the official SDK client.
6. `proxy/transport_stdio.py`: spawn upstream from config only.
7. `config.py` and `config/gateway.yaml`.
8. `crm_server` mock plus E2E test. Accept: SDK client works through the gateway unchanged.

### M2 Auth, registry, audit
9. Auth: static tokens (lite) and OIDC/JWKS (full); protected-resource metadata endpoint.
10. Registry: pins, canonical hash, diffs, status machine, RUG_PULL_SUSPECTED, shadowing, `pin` CLI.
11. Audit: hash chain, serialized appends, INSERT-only role (Postgres), `audit verify`, tamper test. Risk: high (concurrency).
12. Rug-pull mock server. Accept: caught; tamper test passes.

### M3 Policy, rate limit, DLP
13. Rego policies with `opa test`; argument constraints with path canonicalization.
14. OPA client with timeouts and logged fail-open/closed decisions.
15. Token-bucket limiter (Redis Lua, in-memory).
16. DLP detectors and redaction.
17. Accept: OPA tests green; CRM export limit enforced.

### M4 Detection
18. Tier 1 YAML rules and fixtures (<2 ms).
19. Tier 2 ONNX classifier with chunking; model-pull command.
20. Tier 3 judge: interface, Anthropic, OpenAI-compatible, mock; strict schema; no tools.
21. Pipeline: short-circuit, per-tier latency, content-hash cache.
22. Accept: per-tier latency recorded; injection fixtures flagged.

### M5 Taint
23. Labels, session taint, shingle provenance, egress rule. Accept: multi-step exfiltration blocked, benign variant passes. Tune thresholds on the eval suite.
24. **Release v0.1.0 work** (see M9 packaging steps below, minimal form).

### M6 Approvals
25. LangGraph with Postgres checkpointer, REST decision endpoint, Slack webhook (gated), timeout auto-deny. Accept: approval survives restart.

### M7 Eval harness
26. 60+ attack and 60+ benign YAML cases, scripted driver, ablations, metrics, `results.md`, failure analysis.
27. LLM-agent driver, AgentDojo/InjecAgent adapters (flag-gated), adaptive attacker.
28. Results committed only from real `make eval` runs.

### M8 Observability and UI
29. OTel spans and metrics per brief; Grafana dashboard JSON.
30. Jinja2 + HTMX pages with CSRF protection, admin auth, escaped output.

### M9 Packaging and polish
31. Package data: config templates, Tier 1 rules, Rego policies, demo servers inside the wheel.
32. Multi-stage non-root Dockerfile with healthcheck; push to GHCR.
33. `mcp-shield init` and `mcp-shield demo`.
34. README per brief Section 12, SECURITY.md, CONTRIBUTING.md, CHANGELOG, threat-model.md, policy-guide.md, architecture.md.
35. Release workflow: tag, build, test, TestPyPI, PyPI via trusted publishing, image push; `pip-audit`, SBOM, actions pinned by SHA.
36. Pre-release review: security, Python, and silent-failure reviews; secrets scan.

## 6. Testing strategy
- Unit: every module, >=85% on `src/mcp_shield/`; hypothesis for JSON-RPC and audit chain.
- OPA: `opa test policies/`.
- Integration: compose-based, marked `integration`; Postgres opt-in via `MCP_SHIELD_TEST_DATABASE_URL`.
- E2E: one benign flow, one blocked attack.
- Latency regression: p95 < 60 ms without Tier 3.
- Packaging smoke: install built wheel in a clean venv; run lite-mode quickstart.

## 7. Risks
- Scope size: mitigated by phased releases.
- Streamable HTTP compatibility: test against the SDK from M1.
- ML dependency weight and model licensing: extras, on-demand model, license in register.
- Hash-chain races: serialized appends and concurrency test.
- Result credibility: no hand-edited metrics; failures published.
- Gateway as attack target: threat model, secure defaults (no default credentials), UI escaping and CSRF.
- Windows/Linux differences: CI on both.

## 8. Success criteria
- [ ] `pip install mcp-shield` then `mcp-shield init && mcp-shield serve` works with no external services.
- [ ] `docker run` of the GHCR image works with the same config.
- [ ] Reference compose stack runs; `mcp-shield demo` shows a poisoned-tool attack and an exfiltration attempt blocked.
- [ ] `ruff`, `mypy --strict`, tests and coverage (>=85%) pass.
- [ ] README results come from committed `evals/results/` output, including failures.
- [ ] Tagged release publishes to PyPI and GHCR through CI.
- [ ] ADRs, threat model, SECURITY.md complete; secrets scan clean.

## 9. Pending approvals
Accepted: lite plus full modes; phased releases v0.1 to v1.0; `regorus` dependency approved, subject to the M0 spike.
