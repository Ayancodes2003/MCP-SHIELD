"""Audit chain verification."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Engine, select

from mcp_shield.audit.chain import CHAINED_FIELDS, GENESIS_HASH, compute_hash
from mcp_shield.audit.writer import audit_log


@dataclass
class VerifyResult:
    ok: bool
    checked: int
    first_broken_id: int | None = None
    reason: str = ""


def verify_chain(engine: Engine) -> VerifyResult:
    """Walk the chain from genesis; report the first broken link.

    Detects edited rows, deleted or inserted rows in the middle, and reordered ids.
    Truncation of the tail is only detectable against an externally anchored head.
    """
    prev = GENESIS_HASH
    expected_id = 1
    checked = 0
    with engine.connect() as conn:
        for row in conn.execute(select(audit_log).order_by(audit_log.c.id)).mappings():
            if row["id"] != expected_id:
                return VerifyResult(False, checked, expected_id, f"missing or out-of-order id (found {row['id']})")
            if row["prev_hash"] != prev:
                return VerifyResult(False, checked, row["id"], "prev_hash does not match previous record")
            record = {k: row[k] for k in CHAINED_FIELDS}
            if compute_hash(prev, record) != row["hash"]:
                return VerifyResult(False, checked, row["id"], "record content does not match its hash")
            prev = row["hash"]
            expected_id += 1
            checked += 1
    return VerifyResult(True, checked)
