# Threat model

Scope: attacks against agents through MCP (what the gateway defends) and attacks against the gateway itself.
Assets: private data reachable via tools, the agent's tool-use decisions, credentials the gateway holds for upstreams,
and the audit trail. Trust: the gateway, its config and its database are trusted; agents, upstream servers and all tool
metadata/output are untrusted.

## Attacks on agents (what mcp-shield addresses)

| Threat | Control | Residual risk |
|---|---|---|
| Tool poisoning via description/schema text | Tier 1 on name, description and every schema string; new tools pending | Novel phrasing evades rules; a human approving a flagged tool needs `--force` but can still approve it |
| Rug pull | Pin hash re-verified on every call; any change makes the tool pending and logs `RUG_PULL_SUSPECTED` | Window between verification and use; servers that tailor behaviour (not metadata) per caller |
| Tool shadowing | Cross-server tool-name references in descriptions flagged | Shadowing without naming the target tool |
| Indirect injection in outputs | Response scan, hidden-Unicode and encoding normalisation, base64 decoding | Paraphrase, other languages, multi-step splits; scores in the warn band are delivered |
| Exfiltration (egress after private + untrusted) | Taint rule, shingle/atom provenance, recipient-domain constraints | Data the gateway never saw; egress through tools labelled wrongly (unlabelled tools are treated as egress) |
| Argument smuggling | Strict schema, argument constraints, strict address parsing, percent-decoded path normalisation, wildcard denial, NUL handling | Constraints only cover what `agents.yaml` declares |
| Confused deputy across servers | Allowlist per agent/server/tool; taint is cross-server | Policy errors in `agents.yaml` |
| Over-large or abusive calls | Request/response size limits, rate limits, upstream timeouts | Single-process memory buckets are lost on restart |

## Attacks on the gateway

| Threat | Mitigation | Notes |
|---|---|---|
| Detector evasion | Normalisation (NFKC, invisible characters stripped), tag-character decoding, base64 inspection, YAML-extensible rules, optional judge | Fundamentally incomplete; see README limitations |
| Judge prompt injection | Judge has no tools, untrusted text between random-nonce delimiters, delimiter-like text neutralised, strict output schema, failures follow the fail mode | A judge can still be persuaded to under-score; it only runs in the ambiguous band |
| Policy bypass via argument encoding | Paths decoded repeatedly then normalised before comparison; backslashes treated as separators; recipients tokenised on ASCII whitespace/`,`/`;` and each token must be a strict address; builtin/OPA parity tested including NBSP, NUL and double-encoded input | New encodings the upstream interprets differently from the gateway |
| Session fixation / taint reset | Taint keyed by authenticated agent id; upstream session ids bound to the first agent; client-chosen keys opt-in | With `client_header` scope an agent can reset its own taint |
| Token theft | Static tokens stored as SHA-256; OIDC validates signature, `iss`, `aud`, `exp`, algorithm allow-list (no `none`/HS*) | Bearer tokens are bearer tokens: use TLS and short lifetimes |
| Credential leakage | Upstream credentials injected from environment, never returned to agents; stdio children get a minimal environment; audit snapshots always redacted | Secrets in tool arguments that DLP does not recognise are stored in the audit snapshot as sent |
| SSRF | Upstream URLs come only from config; no redirects followed; ambient proxy variables ignored by default | Misconfigured URLs are trusted |
| DNS rebinding / browser access | `Origin` header must be in `limits.allowed_origins` when present | Non-browser clients send no Origin |
| Audit tampering | Hash chain with PK-enforced positions; `audit verify` | Tail truncation needs an external anchor (`audit head`); DB admins can rewrite everything consistently |
| Audit-DB outage | An audit write error fails the request (no unaudited results) | Upstream side effects may already have happened |
| DoS | Body-size cap, response caps, scan-size cap with head+tail sampling, regexes with bounded repetition | No per-IP limiting; failed-auth audit records are unbounded |
| Malicious upstream output size/format | Response size limits, strict JSON/SSE parsing, non-JSON ignored | Only the final response is relayed; interleaved notifications are dropped |

## Hardening checklist

- Terminate TLS in front of the gateway; bind to localhost or a private network.
- Run a single gateway process; keep the SQLite file (or database) writable only by the gateway account. For Postgres use
  a role with `INSERT`/`SELECT` only on `audit_log`.
- Store `mcp-shield audit head` output somewhere the gateway cannot write.
- Review every pending tool diff; treat `--force` approvals as exceptions.
- Label every tool in `tool_labels.yaml`; leave nothing `unlabeled`.
