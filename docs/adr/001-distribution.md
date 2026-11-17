# ADR 001: Distribution

Context: the goal is a tool usable by anyone, not just a compose demo.

Decision: publish a PyPI package `mcp-shield` (CLI plus library) and a non-root GHCR image. The compose stack is a reference deployment only. mcp-shield is an MCP-compliant proxy, not a new protocol.

Alternatives rejected: compose-only distribution (high barrier); a new wire protocol (breaks "agents work unchanged").
