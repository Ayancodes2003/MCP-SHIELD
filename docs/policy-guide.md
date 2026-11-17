# Policy guide

## agents.yaml

```yaml
agents:
  analyst:                      # agent id (token subject / `azp` claim)
    tenant: acme
    roles: [analyst]
    servers:
      crm:
        tools:
          search_customers: {}
          export_customers:
            args:
              limit: {max: 50}
      email:
        tools:
          send_email:
            args:
              to: {email_domains: [acme.com]}
      files:
        tools:
          read_file:
            args:
              path: {path_roots: [/data]}
```

An agent can only reach servers and tools listed here; anything else is denied (`SERVER_NOT_ALLOWED`,
`TOOL_NOT_ALLOWED`, or `AGENT_UNKNOWN` for ids that are not defined). Unknown keys are rejected at load time.

### Argument constraints

| Kind | Meaning |
|---|---|
| `max`, `min` | Numeric bound. The argument becomes **required** and must be a number (booleans and numeric strings are rejected) so omitting a limit cannot mean "unlimited". |
| `enum` | Value must be one of the listed values. |
| `required` | Argument must be present. |
| `email_domains` | String or list of strings. Values are split on commas, semicolons and ASCII whitespace; every token must be a plain `local@domain` address (display names such as `Bob <b@x>` are rejected) whose domain, compared case-insensitively and exactly (no subdomain matching), is listed. |
| `path_roots` | String path. It is percent-decoded repeatedly, backslashes become `/`, dot segments are resolved, and the result must equal a root or sit beneath it. Wildcards (`*`, `?`, also after decoding) and NUL bytes are denied. |

## tool_labels.yaml

Labels per `server -> tool`: `reads_private`, `reads_untrusted`, `egress`, `destructive`, `read_only`. A tool that is
missing here is `unlabeled` and treated as potential egress.

## Rules and reason codes

| Code | Decision | Trigger |
|---|---|---|
| `AGENT_UNKNOWN`, `SERVER_NOT_ALLOWED`, `TOOL_NOT_ALLOWED` | deny | Allowlist |
| `ARG_CONSTRAINT_VIOLATED` | deny | Any argument constraint |
| `TAINT_EGRESS_BLOCKED` | deny | Egress/unlabelled tool while the session has both `private_data` and `untrusted_content` |
| `TAINT_DERIVED_EGRESS` | deny | Egress/unlabelled tool, arguments derived from private data, session has `untrusted_content` |
| `DESTRUCTIVE_REQUIRES_APPROVAL` | require_approval | Tool labelled `destructive` |
| `DETECTION_BLOCK` | deny | Argument detection score >= `block_threshold` |
| `DETECTION_WARN` | require_approval | `warn_threshold` <= score < `block_threshold` |

Any deny reason wins over approval reasons. Gateway-level codes outside policy (audit `reason_codes`): `TOOL_UNKNOWN`,
`TOOL_NOT_APPROVED`, `RUG_PULL_SUSPECTED`, `ARGS_SCHEMA_INVALID`, `ARGS_UNDECLARED`, `SCHEMA_INVALID`, `RATE_LIMITED`,
`DLP_BLOCKED`, `RESPONSE_DLP_BLOCKED`, `OUTPUT_INJECTION_BLOCKED`, `DETECTOR_ERROR_FAIL_CLOSED`, `POLICY_ERROR_FAIL_CLOSED`,
`OUTPUT_REDACTED`, `DETECTION_WARN_OUTPUT`, `UPSTREAM_ERROR`, `UPSTREAM_NO_RESPONSE`, `UPSTREAM_ERROR_RESPONSE`,
`SESSION_OWNER_MISMATCH`, `METHOD_NOT_SUPPORTED`, `AUTH_FAILED`, `NEW_TOOL`, `TOOL_DESCRIPTION_FLAGGED`.

## Backends

- `policy.backend: builtin` (default): Python evaluator, no infrastructure.
- `policy.backend: opa`: queries an OPA server. Export the policies with `mcp-shield policies ./policies`, run
  `opa run --server ./policies`, and set `policy.opa_url`. The gateway pushes `data.agents` and `data.thresholds` on start.

Both are verified equal by tests. If you change a rule, change `policies/*.rego` **and** `policy/builtin.py`, add the case
to `tests/unit/test_policy.py` and `policies/authz_test.rego`, and run `opa test policies/`.

## Detection thresholds

`detection.warn_threshold` (0.6) and `detection.block_threshold` (0.9) apply to Tier 1 scores, to argument scans via the
policy, and to output scans in the router. Tier 1 rule scores are in
[tier1.yaml](../src/mcp_shield/detection/rules/tier1.yaml); add or tune rules there. The Tier 3 judge runs only when a
score lies in `[tier3.low, tier3.high)` and then decides that band.
