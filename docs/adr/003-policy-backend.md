# ADR 003: Policy backend

Status: accepted (revised after the M0 spike).

Context: policies are Rego (brief 5.3). Lite mode must not require an OPA sidecar. The planned in-process engine
`regorus` is not published on PyPI (checked 2026-11-16), so it cannot be a dependency.

Decision: a `PolicyEngine` interface with two backends over one policy definition:

- `OpaClient`: OPA REST sidecar evaluating `policies/*.rego` (full mode, per the brief).
- `BuiltinPolicyEngine`: a pure-Python evaluator mirroring the Rego rules (lite mode, default).

Drift is controlled by tests, not by convention: `tests/unit/test_policy.py` runs every policy case through the builtin
engine and through `opa eval` on the real Rego files, and `tests/e2e/test_opa_live.py` does the same through a live OPA
server and the REST client. Both assert equal decisions and reason codes. Rule changes must update both
implementations and the shared case table. Where the two regex dialects differ (Python Unicode `\s` versus RE2 ASCII
`\s`) the Python patterns use `re.ASCII`.

Alternatives rejected: bundling the OPA binary (per-platform wheels, ~60 MB, subprocess management); requiring OPA even in
lite mode (kills the zero-infrastructure quickstart); building `regorus` bindings from source and vendoring wheels
(per-platform build burden); Rego-to-WASM with a WASM runtime (new dependency, complexity).

Consequence: two implementations must be kept equal by the parity tests; if the tests are skipped (no `opa` binary) CI
must still run them somewhere.
