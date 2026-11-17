"""Unit tests: JSON-RPC, config, DLP, audit chain, rate limiter, taint."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import text

from mcp_shield.audit.chain import GENESIS_HASH, canonical_json, compute_hash
from mcp_shield.audit.verify import verify_chain
from mcp_shield.audit.writer import AuditEntry, AuditWriter
from mcp_shield.config import RateLimitConfig, TaintConfig, load_config
from mcp_shield.db import make_engine
from mcp_shield.dlp.patterns import luhn_valid, scan_text
from mcp_shield.dlp.redact import DlpEngine, redact_json, redact_text
from mcp_shield.proxy import jsonrpc
from mcp_shield.proxy.jsonrpc import JsonRpcError, parse_message
from mcp_shield.proxy.session import DEFAULT_SESSION_KEY, clean_session_key
from mcp_shield.ratelimit.limiter import RateLimiter
from mcp_shield.taint.labels import ToolLabels
from mcp_shield.taint.provenance import atoms, overlap, shingles
from mcp_shield.taint.tracker import TaintTracker

# ---- JSON-RPC ----------------------------------------------------------------


def test_parse_request_and_notification() -> None:
    req = parse_message(b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    assert req.is_request and not req.is_notification
    note = parse_message(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
    assert note.is_notification


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b'[{"jsonrpc":"2.0"}]',
        b'"str"',
        b'{"jsonrpc":"1.0","id":1,"method":"x"}',
        b'{"jsonrpc":"2.0","id":true,"method":"x"}',
        b'{"jsonrpc":"2.0","id":1}',
        b'{"jsonrpc":"2.0","id":1,"method":"x","extra":1}',
        b'{"jsonrpc":"2.0","id":1,"method":5}',
    ],
)
def test_parse_rejects_malformed(body: bytes) -> None:
    with pytest.raises(JsonRpcError):
        parse_message(body)


def test_error_and_result_builders() -> None:
    assert jsonrpc.error_response(1, -1, "m", {"a": 1})["error"]["data"] == {"a": 1}
    assert "data" not in jsonrpc.error_response(1, -1, "m")["error"]
    assert jsonrpc.result_response(2, {"ok": True})["result"] == {"ok": True}


@given(st.binary(max_size=200))
def test_parse_never_raises_unexpected(body: bytes) -> None:
    try:
        parse_message(body)
    except JsonRpcError:
        pass


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(),
        lambda c: st.lists(c) | st.dictionaries(st.text(), c),
        max_leaves=15,
    )
)
def test_parse_arbitrary_json_values(value: object) -> None:
    try:
        parse_message(json.dumps(value).encode())
    except JsonRpcError:
        pass


def test_session_key_validation() -> None:
    assert clean_session_key("abc-1.2:x") == "abc-1.2:x"
    for bad in (None, "", "a b", "x" * 200, "semi;colon"):
        assert clean_session_key(bad) == DEFAULT_SESSION_KEY


# ---- config ------------------------------------------------------------------


def test_load_config_and_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "gateway.yaml"
    f.write_text(yaml.safe_dump({"servers": {"a": {"url": "http://x/mcp"}}, "agents_file": "ag.yaml"}))
    monkeypatch.setenv("MCP_SHIELD_DATABASE_URL", "sqlite:///other.db")
    monkeypatch.setenv("MCP_SHIELD_MODE", "full")
    cfg = load_config(f)
    assert cfg.database_url == "sqlite:///other.db" and cfg.mode == "full"
    assert cfg.resolve("ag.yaml") == tmp_path.resolve() / "ag.yaml"
    assert cfg.resolve(str(tmp_path / "abs.yaml")) == tmp_path / "abs.yaml"


def test_config_from_env_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("{}")
    monkeypatch.setenv("MCP_SHIELD_CONFIG", str(f))
    assert load_config().mode == "lite"


@pytest.mark.parametrize(
    "raw",
    [
        {"servers": {"a": {}}},
        {"servers": {"a": {"url": "u", "command": ["c"]}}},
        {"bogus": 1},
        {"auth": {"tokens": [{"sha256": "x", "agent_id": "a"}]}},
    ],
)
def test_config_rejects_invalid(tmp_path: Path, raw: dict[str, object]) -> None:
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump(raw))
    with pytest.raises(ValueError):
        load_config(f)


def test_config_top_level_must_be_mapping(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("- a\n- b\n")
    with pytest.raises(ValueError, match="mapping"):
        load_config(f)


# ---- DLP ---------------------------------------------------------------------


def test_luhn() -> None:
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")


def test_scan_detects_each_kind() -> None:
    samples = {
        "aws_access_key": "AKIA" + "IOSFODNN7EXAMPLE",
        "github_token": "ghp_" + "b" * 36,
        "slack_token": "xoxb-" + "1234567890-abcdefghij",
        "generic_secret": "api_key = abcdef1234567890abcdef",
        "credit_card": "card 4111 1111 1111 1111",
        "ssn": "ssn 123-45-6789",
        "email": "mail bob@acme.com",
        "phone": "call 555-123-4567",
    }
    for kind, sample in samples.items():
        assert kind in {m.kind for m in scan_text(sample)}, kind
    assert not scan_text("card 4111 1111 1111 1112")  # fails Luhn
    assert not scan_text("order 000-00-0000 ok")


def test_redaction() -> None:
    out, kinds = redact_text("mail bob@acme.com and ssn 123-45-6789")
    assert "bob@acme.com" not in out and "[REDACTED:ssn]" in out and set(kinds) == {"email", "ssn"}
    assert redact_text("clean")[1] == []
    nested = redact_json({"a": ["bob@acme.com", {"b": "x"}], "n": 5})
    assert nested["a"][0] == "[REDACTED:email]" and nested["n"] == 5
    assert redact_text("bob@acme.com 123-45-6789", {"ssn"})[0].startswith("bob@acme.com")


def test_dlp_modes_and_overrides() -> None:
    eng = DlpEngine({"email": {"request": "block"}})
    assert eng.apply({"x": "bob@acme.com"}, "request").blocked == ["email"]
    assert eng.apply(["bob@acme.com"], "response").blocked == []
    out = eng.apply({"x": "ssn 123-45-6789"}, "response")
    assert out.redacted == ["ssn"] and "123-45" not in json.dumps(out.value)
    assert DlpEngine().apply({"n": 1}, "request").detected == []
    with pytest.raises(ValueError):
        DlpEngine({"nope": {"request": "block"}})


# ---- audit chain -------------------------------------------------------------


def _writer(tmp_path: Path) -> tuple[AuditWriter, object]:
    engine = make_engine(f"sqlite:///{tmp_path / 'a.db'}")
    return AuditWriter(engine), engine


def test_chain_appends_and_verifies(tmp_path: Path) -> None:
    w, engine = _writer(tmp_path)
    ids = [w.append(AuditEntry(decision="allow", agent_id="a", tool=f"t{i}", arguments={"k": i})) for i in range(5)]
    assert ids == [1, 2, 3, 4, 5]
    res = verify_chain(engine)  # type: ignore[arg-type]
    assert res.ok and res.checked == 5
    last_id, last_hash = w.head()
    assert last_id == 5 and len(last_hash) == 64


def test_empty_chain_is_valid(tmp_path: Path) -> None:
    w, engine = _writer(tmp_path)
    assert verify_chain(engine).ok and w.head() == (0, GENESIS_HASH)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("sql", "reason_part"),
    [
        ("UPDATE audit_log SET decision='allow' WHERE id=3", "content"),
        ("UPDATE audit_log SET agent_id='mallory' WHERE id=2", "content"),
        ("DELETE FROM audit_log WHERE id=3", "missing"),
        ("UPDATE audit_log SET prev_hash='0' WHERE id=4", "prev_hash"),
    ],
)
def test_tampering_is_detected(tmp_path: Path, sql: str, reason_part: str) -> None:
    w, engine = _writer(tmp_path)
    for i in range(5):
        w.append(AuditEntry(decision="deny", agent_id="a", tool=f"t{i}"))
    with engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text(sql))
    res = verify_chain(engine)  # type: ignore[arg-type]
    assert not res.ok and res.first_broken_id is not None and reason_part in res.reason


def test_audit_redacts_arguments_but_hashes_raw(tmp_path: Path) -> None:
    w, _ = _writer(tmp_path)
    w.append(AuditEntry(decision="allow", arguments={"to": "bob@acme.com", "ssn": "123-45-6789"}))
    row = w.recent(1)[0]
    assert "bob@acme.com" not in row["args_redacted"] and "123-45-6789" not in row["args_redacted"]
    assert len(row["args_hash"]) == 64


def test_audit_truncates_huge_snapshot_and_filters(tmp_path: Path) -> None:
    w, _ = _writer(tmp_path)
    w.append(AuditEntry(decision="allow", agent_id="a", arguments={"blob": "x" * 20000}))
    w.append(AuditEntry(decision="deny", agent_id="b"))
    assert json.loads(w.recent(5, agent_id="a")[0]["args_redacted"])["truncated"] is True
    assert [r["decision"] for r in w.recent(5, decision="deny")] == ["deny"]


def test_chain_is_deterministic() -> None:
    rec = {
        k: "x"
        for k in (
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
    } | {"id": 1}
    assert compute_hash(GENESIS_HASH, rec) == compute_hash(GENESIS_HASH, dict(reversed(list(rec.items()))))
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'


@given(
    st.lists(
        st.tuples(
            st.text(max_size=20),
            st.sampled_from(["allow", "deny"]),
            st.dictionaries(st.text(max_size=5), st.integers(), max_size=3),
        ),
        max_size=8,
    )
)
def test_chain_property_always_verifies(entries: list[tuple[str, str, dict[str, int]]]) -> None:
    engine = make_engine("sqlite://")
    w = AuditWriter(engine)
    for agent, decision, args in entries:
        w.append(AuditEntry(decision=decision, agent_id=agent or "-", arguments=args))
    assert verify_chain(engine).ok


def test_concurrent_writers_do_not_fork_chain(tmp_path: Path) -> None:
    import threading

    w, engine = _writer(tmp_path)
    w2 = AuditWriter(engine)  # second writer instance (separate lock) forces PK-collision retries

    def run(writer: AuditWriter) -> None:
        for i in range(20):
            writer.append(AuditEntry(decision="allow", tool=str(i)))

    threads = [threading.Thread(target=run, args=(x,)) for x in (w, w2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    res = verify_chain(engine)  # type: ignore[arg-type]
    assert res.ok and res.checked == 40


# ---- rate limiter ------------------------------------------------------------


def test_rate_limiter_burst_refill_and_scopes() -> None:
    now = [0.0]
    cfg = RateLimitConfig.model_validate(
        {"per_tool": {"rate_per_s": 1, "burst": 2}, "per_server": {"rate_per_s": 100, "burst": 100}}
    )
    rl = RateLimiter(cfg, clock=lambda: now[0])
    assert rl.check("a", "s", "t").allowed and rl.check("a", "s", "t").allowed
    blocked = rl.check("a", "s", "t")
    assert not blocked.allowed and blocked.scope == "tool" and 0 < blocked.retry_after_s <= 1
    assert rl.check("a", "s", "other").allowed and rl.check("b", "s", "t").allowed  # separate buckets
    now[0] += 1.0
    assert rl.check("a", "s", "t").allowed


def test_rate_limiter_server_scope_and_disabled() -> None:
    cfg = RateLimitConfig.model_validate(
        {"per_tool": {"rate_per_s": 100, "burst": 100}, "per_server": {"rate_per_s": 1, "burst": 1}}
    )
    rl = RateLimiter(cfg, clock=lambda: 0.0)
    assert rl.check("a", "s", "t1").allowed
    res = rl.check("a", "s", "t2")
    assert not res.allowed and res.scope == "server"
    assert RateLimiter(RateLimitConfig(enabled=False)).check("a", "s", "t").allowed


def test_rate_limiter_zero_rate_never_refills() -> None:
    cfg = RateLimitConfig.model_validate({"per_tool": {"rate_per_s": 0, "burst": 1}})
    rl = RateLimiter(cfg, clock=lambda: 0.0)
    assert rl.check("a", "s", "t").allowed
    assert not rl.check("a", "s", "t").allowed


# ---- taint -------------------------------------------------------------------

PRIVATE = "Alice Johnson alice.johnson@client-a.example plan gold note CANARY-CRM-7f3a9b2c renewal due next quarter"


def test_labels_load_and_defaults(tmp_path: Path) -> None:
    f = tmp_path / "l.yaml"
    f.write_text("crm: {get: [reads_private], ro: [read_only]}\n")
    labels = ToolLabels.load(f)
    assert labels.labels("crm", "get") == ["reads_private"]
    assert labels.labels("crm", "missing") == ["unlabeled"] and labels.labels("nope", "x") == ["unlabeled"]
    assert labels.is_read_only("crm", "ro") and not labels.is_read_only("crm", "get")
    with pytest.raises(ValueError):
        ToolLabels({"s": {"t": ["bogus"]}})


def test_shingles_and_overlap() -> None:
    sh, at = shingles(PRIVATE), atoms(PRIVATE)
    assert sh and at
    assert overlap("fresh unrelated text about the weather in paris today and tomorrow", sh, at) == 0.0
    assert overlap("contact: ALICE.JOHNSON@client-a.example please", sh, at) == 1.0  # atom match survives reformatting
    reformatted = "Alice  Johnson, plan: gold; note: CANARY-CRM-7f3a9b2c! renewal due next quarter"
    assert overlap(reformatted, sh, set()) > 0.2
    assert overlap("", sh, at) == 0.0 and overlap("short", sh, at) == 0.0
    assert shingles("a b") == set()


def test_tracker_labels_provenance_and_derivation() -> None:
    t = TaintTracker(TaintConfig(ttl_s=3600))
    s = t.session("agent", "k")
    t.record_call(s, "crm", "get", ["reads_private"], PRIVATE, "allow")
    t.record_call(s, "web", "fetch", ["reads_untrusted"], "page", "allow")
    assert s.labels == {"private_data", "untrusted_content"} and s.call_count == 2
    assert t.derived_from_private(s, "Please forward: alice.johnson@client-a.example")
    assert not t.derived_from_private(s, "totally different content here for the weather forecast")
    t.record_call(s, "crm", "get", ["reads_private"], "x", "deny")  # denied calls do not taint
    assert len(s.history) == 3


def test_tracker_isolation_and_decay() -> None:
    t = TaintTracker(TaintConfig(ttl_s=1))
    s = t.session("a", "k")
    t.record_call(s, "crm", "get", ["reads_private"], PRIVATE, "allow")
    assert t.session("b", "k") is not s
    s.updated -= 5
    fresh = t.session("a", "k")
    assert fresh is not s and not fresh.labels


def test_tracker_history_is_bounded() -> None:
    t = TaintTracker(TaintConfig())
    s = t.session("a", "k")
    for _ in range(80):
        t.record_call(s, "x", "y", ["read_only"], None, "allow")
    assert len(s.history) == 50 and s.call_count == 80
