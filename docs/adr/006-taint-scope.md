# ADR 006: Taint scope is the authenticated agent

Context: taint must follow the agent across servers (private data from CRM, untrusted page from web, egress through
e-mail), and agents connect to each server alias separately, so an MCP session id cannot carry it. A client-supplied
session key would be convenient for isolating independent tasks, but a compromised agent could simply present a new key
to shed its taint and exfiltrate.

Decision: taint state is keyed by the authenticated agent id by default (`taint.session_scope: agent`), with TTL decay
(`taint.ttl_s`). The `X-MCP-Shield-Session` header is honoured only when the operator sets
`taint.session_scope: client_header`. Upstream `Mcp-Session-Id` values are bound to the first agent that uses them.

Alternatives rejected: gateway-issued session tokens (the agent could still start a new one); per-MCP-session taint
(cannot span servers); no decay (a single tainted call would block an agent forever).

Consequence: independent tasks of one agent share taint until the TTL expires or the operator restarts the gateway.
A reset endpoint is a candidate for a later release.
