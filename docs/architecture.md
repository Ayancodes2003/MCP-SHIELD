# Architecture

## Components

| Package (`src/mcp_shield/`) | Responsibility |
|---|---|
| `proxy/jsonrpc.py` | Strict JSON-RPC 2.0 parsing (batches and non-integer/string ids rejected), error builders |
| `proxy/routes.py` | `POST /mcp/{alias}`, origin check, body-size limit, auth, protected-resource metadata, health |
| `proxy/router.py` | `Gateway`: owns all components; `tools/list` and `tools/call` pipelines; session-owner binding |
| `proxy/transport_http.py`, `transport_stdio.py` | Upstream clients: Streamable HTTP (JSON and SSE responses) and spawned stdio servers |
| `auth/` | Static bearer tokens (SHA-256, constant-time compare) and OIDC JWT validation with JWKS caching |
| `registry/` | Tool pins (SHA-256 of description, schema, annotations), diffs, rug-pull state machine |
| `policy/` | `agents.yaml` models, policy input builder, builtin evaluator, OPA REST client |
| `detection/` | Tier 1 rules, Tier 3 judge + providers, cascade pipeline with cache and fail modes |
| `taint/` | Tool labels, per-agent session taint, shingle/atom provenance |
| `dlp/` | Secret/PII detectors (regex + Luhn), detect/redact/block per direction |
| `ratelimit/` | In-memory token buckets |
| `audit/` | Hash chain, SQLAlchemy writer, verifier |
| `cli.py` | `serve`, `init`, `token`, `pin`, `audit`, `policies` |

Policies live in [policies/](../policies) (Rego, tested with `opa test`).

## `tools/call` pipeline

1. **Registry**: fetch the live tool list over the gateway's own upstream session (`registry.tools_ttl_s: 0` = every
   call), pin/diff each definition, and require `status = approved` and `live hash == approved hash`.
2. **Schema**: validate arguments against the tool's JSON Schema; reject undeclared arguments (`strict_arguments`).
3. **Rate limit**: token bucket per (agent, tool) and (agent, server); error carries `retry_after_s`.
4. **DLP (request)**: block or redact secrets/PII per configured mode.
5. **Detection (arguments)**: Tier 1 (+ optional judge) over string arguments.
6. **Policy**: input document (identity, server, tool, arguments, normalised paths, labels, detection summary, session
   taint, `data_derived_from_private`) evaluated by the builtin engine or OPA; result is `allow | deny |
   require_approval` plus stable reason codes.
7. **Approval**: `require_approval` returns an `APPROVAL_REQUIRED` error with a retry hint (workflow not yet built).
8. **Forward** to the upstream with the client's session id.
9. **Response scan**: DLP (redact/block), detection; a score at or above `block_threshold` blocks the output; in the
   warn band the output is delivered but the session is marked `untrusted_content`.
10. **Taint update and audit**: labels and provenance are updated only after an allowed call; one audit record per decision.

`tools/list` forwards to the upstream, detects on and pins every definition, and returns only tools that are approved,
unchanged, and in the calling agent's allowlist. Other client methods are refused except `initialize`, `ping` and
`notifications/*` (which pass through; `resources`, `prompts` and `completions` capabilities are stripped from the
`initialize` result).

## Sessions and taint

Taint is keyed by the authenticated agent id (see ADR 006). Labels: a call to a `reads_private` tool adds
`private_data`; `reads_untrusted` adds `untrusted_content`. Outputs of `reads_private` tools are stored as hashed
8-token shingles and "atoms" (e-mail addresses, long digit runs, long opaque tokens). On calls to egress (or unlabelled)
tools the arguments are matched against provenance; an overlap of at least `taint.overlap_threshold` of shingles, or
any atom match, sets `data_derived_from_private`. State expires after `taint.ttl_s`.

Upstream session ids are bound to the first agent that uses them; another agent presenting the same id is refused.

## Stdio upstreams

One child process serves all clients, so the gateway performs MCP initialization itself, answers client `initialize`
requests from the cached result and swallows `notifications/initialized`. Children receive only a small allow-list of
environment variables plus those configured for the server.

## Audit chain

`hash = sha256(prev_hash || canonical_json(record))` over id, timestamp, tenant, agent, session, server, tool, decision,
reason codes, detection summary, argument hash and redacted argument snapshot. `id` is the primary key and is assigned as
`last id + 1` inside the append transaction, so concurrent writers cannot fork the chain (a collision retries).
`mcp-shield audit verify` walks the chain and reports the first broken link.

## Policy backends

`PolicyEngine.evaluate(input) -> PolicyDecision`. `BuiltinPolicyEngine` mirrors the Rego policies in Python; `OpaClient`
queries `data.mcp_shield.authz.result` on an OPA server after pushing compiled `data.agents` and `data.thresholds`.
`tests/unit/test_policy.py` and `tests/e2e/test_opa_live.py` assert both agree on every policy case.
