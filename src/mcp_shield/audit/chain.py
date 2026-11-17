"""Hash chain primitives for the audit log."""

from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64

# Fields covered by the hash, in addition to prev_hash.
CHAINED_FIELDS = (
    "id",
    "ts",
    "tenant",
    "agent_id",
    "session_id",
    "server",
    "tool",
    "decision",
    "reason_codes",
    "detection",
    "args_hash",
    "args_redacted",
)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8 characters kept."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """sha256(prev_hash || canonical_json(record)) over the chained fields."""
    body = {k: record[k] for k in CHAINED_FIELDS}
    return hashlib.sha256((prev_hash + canonical_json(body)).encode("utf-8")).hexdigest()
