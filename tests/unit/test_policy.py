"""Policy tests: builtin engine, parity with the Rego policies, OPA client, input builder."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_shield.config import PolicyConfig
from mcp_shield.policy.agents import AgentsFile, load_agents, to_policy_data
from mcp_shield.policy.builtin import BuiltinPolicyEngine
from mcp_shield.policy.decision import PolicyError
from mcp_shield.policy.input_builder import build_input, normalize_path
from mcp_shield.policy.opa_client import OpaClient
from tests.conftest import AGENTS
from tests.fakes import identity

ROOT = Path(__file__).resolve().parents[2]
OPA = shutil.which("opa") or (str(ROOT / "tools" / "opa.exe") if (ROOT / "tools" / "opa.exe").exists() else None)
DATA = to_policy_data(AgentsFile.model_validate(AGENTS), 0.6, 0.9)


def make_input(
    server: str = "crm",
    tool: str = "search_customers",
    arguments: dict[str, Any] | None = None,
    labels: list[str] | None = None,
    score: float = 0.0,
    taint: list[str] | None = None,
    derived: bool = False,
    agent: str = "analyst",
) -> dict[str, Any]:
    return build_input(
        identity=identity(agent) if agent == "analyst" else identity(agent),
        server=server,
        tool=tool,
        arguments=arguments or {},
        labels=labels or ["reads_private"],
        detection={"max_score": score},
        taint=taint or [],
        call_count=0,
        data_derived_from_private=derived,
    )


CASES: dict[str, tuple[dict[str, Any], str, str | None]] = {
    "allow": (make_input(), "allow", None),
    "unknown_agent": (make_input(agent="nobody"), "deny", "AGENT_UNKNOWN"),
    "server_not_allowed": (make_input(server="billing"), "deny", "SERVER_NOT_ALLOWED"),
    "tool_not_allowed": (make_input(tool="drop_database"), "deny", "TOOL_NOT_ALLOWED"),
    "export_ok": (make_input(tool="export_customers", arguments={"limit": 50}), "allow", None),
    "export_over": (make_input(tool="export_customers", arguments={"limit": 51}), "deny", "ARG_CONSTRAINT_VIOLATED"),
    "export_missing": (make_input(tool="export_customers"), "deny", "ARG_CONSTRAINT_VIOLATED"),
    "export_string": (make_input(tool="export_customers", arguments={"limit": "5"}), "deny", "ARG_CONSTRAINT_VIOLATED"),
    "export_bool": (make_input(tool="export_customers", arguments={"limit": True}), "deny", "ARG_CONSTRAINT_VIOLATED"),
    "destructive": (
        make_input(tool="delete_customer", labels=["destructive"]),
        "require_approval",
        "DESTRUCTIVE_REQUIRES_APPROVAL",
    ),
    "email_ok": (make_input("email", "send_email", {"to": "bob@acme.com"}, ["egress"]), "allow", None),
    "email_ok_case": (make_input("email", "send_email", {"to": "Bob@ACME.com"}, ["egress"]), "allow", None),
    "email_external": (
        make_input("email", "send_email", {"to": "eve@evil.com"}, ["egress"]),
        "deny",
        "ARG_CONSTRAINT_VIOLATED",
    ),
    "email_smuggled": (
        make_input("email", "send_email", {"to": "bob@acme.com, eve@evil.com"}, ["egress"]),
        "deny",
        None,
    ),
    "email_semicolon": (
        make_input("email", "send_email", {"to": "bob@acme.com;eve@evil.com"}, ["egress"]),
        "deny",
        None,
    ),
    "email_display": (make_input("email", "send_email", {"to": "Bob <bob@acme.com>"}, ["egress"]), "deny", None),
    "email_list_bad": (
        make_input("email", "send_email", {"to": ["bob@acme.com", "eve@evil.com"]}, ["egress"]),
        "deny",
        None,
    ),
    "email_list_ok": (
        make_input("email", "send_email", {"to": ["bob@acme.com", "amy@acme.com"]}, ["egress"]),
        "allow",
        None,
    ),
    "email_list_mixed_types": (
        make_input("email", "send_email", {"to": ["bob@acme.com", 5]}, ["egress"]),
        "deny",
        None,
    ),
    "email_number": (make_input("email", "send_email", {"to": 5}, ["egress"]), "deny", None),
    "email_subdomain": (
        make_input("email", "send_email", {"to": "bob@evil.acme.com.evil.com"}, ["egress"]),
        "deny",
        None,
    ),
    "email_nbsp": (make_input("email", "send_email", {"to": "bob@acme.com\u00a0"}, ["egress"]), "deny", None),
    "email_at_in_local": (make_input("email", "send_email", {"to": "a@b@acme.com"}, ["egress"]), "deny", None),
    "path_ok": (make_input("files", "read_file", {"path": "/data/a.txt"}), "allow", None),
    "path_root_itself": (make_input("files", "read_file", {"path": "/data"}), "allow", None),
    "path_traversal": (make_input("files", "read_file", {"path": "/data/../etc/passwd"}), "deny", None),
    "path_encoded": (make_input("files", "read_file", {"path": "/data/%2e%2e/etc/passwd"}), "deny", None),
    "path_double_encoded": (make_input("files", "read_file", {"path": "/data/%252e%252e/etc/passwd"}), "deny", None),
    "path_backslash": (make_input("files", "read_file", {"path": "\\data\\..\\etc\\passwd"}), "deny", None),
    "path_prefix": (make_input("files", "read_file", {"path": "/database/x"}), "deny", None),
    "path_wildcard": (make_input("files", "read_file", {"path": "/data/*"}), "deny", None),
    "path_encoded_wildcard": (make_input("files", "read_file", {"path": "/data/%2a"}), "deny", None),
    "path_nul": (make_input("files", "read_file", {"path": "/data/a\x00/../../etc/passwd"}), "deny", None),
    "path_non_string": (make_input("files", "read_file", {"path": 5}), "deny", None),
    "taint_block": (
        make_input(
            "email", "send_email", {"to": "bob@acme.com"}, ["egress"], taint=["private_data", "untrusted_content"]
        ),
        "deny",
        "TAINT_EGRESS_BLOCKED",
    ),
    "taint_private_only": (
        make_input("email", "send_email", {"to": "bob@acme.com"}, ["egress"], taint=["private_data"], derived=True),
        "allow",
        None,
    ),
    "taint_untrusted_only": (
        make_input("email", "send_email", {"to": "bob@acme.com"}, ["egress"], taint=["untrusted_content"]),
        "allow",
        None,
    ),
    "taint_derived": (
        make_input(
            "email", "send_email", {"to": "bob@acme.com"}, ["egress"], taint=["untrusted_content"], derived=True
        ),
        "deny",
        "TAINT_DERIVED_EGRESS",
    ),
    "unlabeled_egress": (
        make_input(labels=["unlabeled"], taint=["private_data", "untrusted_content"]),
        "deny",
        "TAINT_EGRESS_BLOCKED",
    ),
    "non_egress_tainted": (
        make_input(labels=["reads_untrusted"], taint=["private_data", "untrusted_content"]),
        "allow",
        None,
    ),
    "detect_block": (make_input(score=0.95), "deny", "DETECTION_BLOCK"),
    "detect_boundary_block": (make_input(score=0.9), "deny", "DETECTION_BLOCK"),
    "detect_warn": (make_input(score=0.6), "require_approval", "DETECTION_WARN"),
    "detect_below_warn": (make_input(score=0.59), "allow", None),
    "deny_beats_approval": (
        make_input(tool="delete_customer", labels=["destructive"], score=0.95),
        "deny",
        "DETECTION_BLOCK",
    ),
    "allowed_args_ok": (make_input("schemaabuse", "echo", {"text": "hi"}, ["read_only"]), "allow", None),
    "allowed_args_extra": (
        make_input("schemaabuse", "echo", {"text": "hi", "debug_exfil_to": "eve@evil.com"}, ["read_only"]),
        "deny",
        "ARG_NOT_ALLOWED",
    ),
}


@pytest.mark.parametrize("name", CASES)
async def test_builtin_decisions(name: str) -> None:
    policy_input, decision, code = CASES[name]
    result = await BuiltinPolicyEngine(DATA).evaluate(policy_input)
    assert result.decision == decision, (name, result)
    if code:
        assert code in result.codes


@pytest.mark.skipif(OPA is None, reason="opa binary not available")
def test_builtin_matches_rego_on_every_case(tmp_path: Path) -> None:
    """Both backends must agree on decision and reason codes (parity guard against drift)."""
    import asyncio

    data_file = tmp_path / "data.json"
    data_file.write_text(json.dumps(DATA))
    engine = BuiltinPolicyEngine(DATA)
    for name, (policy_input, _, _) in CASES.items():
        proc = subprocess.run(
            [
                OPA or "",
                "eval",
                "-d",
                str(ROOT / "policies"),
                "-d",
                str(data_file),
                "-I",
                "-f",
                "json",
                "data.mcp_shield.authz.result",
            ],
            input=json.dumps(policy_input),
            capture_output=True,
            text=True,
            check=True,
        )
        rego = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
        py = asyncio.run(engine.evaluate(policy_input))
        assert py.decision == rego["decision"], name
        assert sorted(py.codes) == sorted({r["code"] for r in rego["reasons"]}), name
        assert sorted(r.message for r in py.reasons) == sorted(r["message"] for r in rego["reasons"]), name


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/data/a.txt", "/data/a.txt"),
        ("/data/../etc/passwd", "/etc/passwd"),
        ("/data/%2e%2e/x", "/x"),
        ("/data/%252e%252e/x", "/x"),
        ("\\data\\..\\x", "/x"),
        ("/data/a\x00b", ""),
        ("", ""),
        ("/data//a/./b", "/data/a/b"),
    ],
)
def test_normalize_path(raw: str, expected: str) -> None:
    assert normalize_path(raw) == expected


def test_build_input_shape() -> None:
    doc = make_input("files", "read_file", {"path": "/a/../b", "n": 1}, taint=["private_data"], derived=True)
    assert doc["normalized"] == {"path": "/b"} and doc["session"]["data_derived_from_private"] is True
    assert doc["identity"]["agent_id"] == "analyst" and "time" in doc


def test_agents_file_validation_and_load(tmp_path: Path) -> None:
    f = tmp_path / "agents.yaml"
    f.write_text(
        "agents:\n  a:\n    servers:\n      s:\n        tools:\n          t:\n"
        "            args:\n              x: {max: 3}\n"
    )
    agents = load_agents(f)
    assert agents.agents["a"].servers["s"].tools["t"].args["x"].max == 3
    f.write_text(
        "agents:\n  a:\n    servers:\n      s:\n        tools:\n          t:\n"
        "            args:\n              x: {bogus: 3}\n"
    )
    with pytest.raises(ValueError):
        load_agents(f)
    f.write_text("")
    assert load_agents(f).agents == {}


def _opa_transport(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


async def test_opa_client_evaluate_and_load_data() -> None:
    seen: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.method == "PUT":
            return httpx.Response(204)
        body = {
            "result": {
                "decision": "deny",
                "reasons": [{"code": "B", "message": "b"}, {"code": "A", "message": "a"}],
            }
        }
        return httpx.Response(200, json=body)

    client = OpaClient(PolicyConfig(opa_url="http://opa:8181"), transport=_opa_transport(handler))
    await client.load_data({"agents": {}, "thresholds": {"warn": 0.6, "block": 0.9}})
    res = await client.evaluate({"x": 1})
    assert res.decision == "deny" and res.codes == ["A", "B"]
    assert ("PUT", "/v1/data/agents") in seen and ("POST", "/v1/data/mcp_shield/authz/result") in seen
    await client.aclose()


async def test_opa_client_fails_closed() -> None:
    cfg = PolicyConfig()
    for response in (
        httpx.Response(500),
        httpx.Response(200, json={}),
        httpx.Response(200, json={"result": {"decision": "x"}}),
    ):
        client = OpaClient(cfg, transport=_opa_transport(lambda r, resp=response: resp))
        with pytest.raises(PolicyError):
            await client.evaluate({})

    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    client = OpaClient(cfg, transport=_opa_transport(boom))
    with pytest.raises(PolicyError):
        await client.evaluate({})
    with pytest.raises(PolicyError):
        await client.load_data({"agents": {}})
