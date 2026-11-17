"""Live OPA server test: the REST backend must agree with the builtin engine on every policy case."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator

import httpx
import pytest

from mcp_shield.config import PolicyConfig
from mcp_shield.policy.builtin import BuiltinPolicyEngine
from mcp_shield.policy.opa_client import OpaClient
from tests.conftest import free_port
from tests.unit.test_policy import CASES, DATA, OPA, ROOT

pytestmark = pytest.mark.skipif(OPA is None, reason="opa binary not available")


@pytest.fixture
def opa_url() -> Iterator[str]:
    port = free_port()
    proc = subprocess.Popen(
        [OPA or "", "run", "--server", f"--addr=127.0.0.1:{port}", "--log-level=error", str(ROOT / "policies")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("opa did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


async def test_rest_backend_matches_builtin(opa_url: str) -> None:
    client = OpaClient(PolicyConfig(opa_url=opa_url))
    await client.load_data(DATA)
    builtin = BuiltinPolicyEngine(DATA)
    for name, (policy_input, _, _) in CASES.items():
        remote = await client.evaluate(policy_input)
        local = await builtin.evaluate(policy_input)
        assert remote.decision == local.decision, name
        assert sorted(remote.codes) == sorted(local.codes), name
    await client.aclose()


async def test_missing_data_fails_closed_or_denies(opa_url: str) -> None:
    """Without loaded agent data every call is denied (unknown agent), never allowed."""
    client = OpaClient(PolicyConfig(opa_url=opa_url))
    case = CASES["allow"][0]
    try:
        result = await client.evaluate(case)
        assert result.decision != "allow"
    except Exception as exc:
        assert exc.__class__.__name__ == "PolicyError"
    await client.aclose()
