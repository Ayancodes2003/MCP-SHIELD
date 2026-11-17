from __future__ import annotations

from pathlib import Path

import pytest

from tests.fakes import FakeUpstream, approve_all, make_gateway, send, tool

pytestmark = pytest.mark.asyncio


async def test_reset_session_state_clears_taint_and_caches(tmp_path: Path) -> None:
    gw = make_gateway(tmp_path, {"crm": FakeUpstream([tool("search_customers")])})
    await approve_all(gw, "crm")
    await send(gw, "crm", "tools/call", {"name": "search_customers", "arguments": {"text": "a"}})
    assert gw.session_state("analyst", "default").labels
    gw.reset_session_state()
    assert not gw.session_state("analyst", "default").labels
    assert gw.registry.get("crm", "search_customers") is not None  # pins survive
