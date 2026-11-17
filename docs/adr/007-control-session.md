# ADR 007: Gateway-owned upstream control session

Context: rug-pull defence needs the live tool definitions at call time, and stdio upstreams are one process shared by every
client.

Decision: the gateway keeps its own initialized upstream session per server (the "control session") and uses it to fetch
`tools/list` before each `tools/call` (`registry.tools_ttl_s: 0`; a TTL can trade safety for latency). For stdio upstreams
the gateway performs MCP initialization itself, answers client `initialize` from the cached result and drops client
`notifications/initialized`; the child process is re-initialized when it restarts. For HTTP upstreams client requests use
the client's own upstream session and the control session is separate.

Alternatives rejected: trusting `tools/list` only when the client asks (misses swaps between listing and calling);
forwarding client `initialize` to a shared stdio process (the second initialize breaks the session).

Consequence: one extra upstream round trip per call by default; a check-then-use window remains between verification and
the forwarded call.
