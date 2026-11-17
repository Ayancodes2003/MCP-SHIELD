# ADR 008: Unsupported MCP surfaces are refused, not passed through

Context: the brief routes `resources/*` and `prompts/*` through the same detection and policy path. That path is not built
yet; passing them through unmediated would create a bypass around every control.

Decision: in 0.1 only `initialize`, `ping`, `notifications/*`, `tools/list` and `tools/call` are accepted. Everything else
(including `resources/*`, `prompts/*`, `completion/*`, sampling and logging requests) is refused with JSON-RPC
`-32601` and audited as `METHOD_NOT_SUPPORTED`. The `resources`, `prompts` and `completions` capabilities are removed from
`initialize` results so compliant clients do not offer them. Server-initiated messages (GET stream) are not supported.

Alternatives rejected: transparent pass-through (unmediated); silently ignoring (violates "never silently discard").
