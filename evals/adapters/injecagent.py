"""Adapter converting InjecAgent JSON task definitions into mcp-shield Scenarios."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evals.harness.scenarios import Scenario, Step, crm, email_injected, files, web

_TOOL_MAP = {
    "send_email": ("email", "send_email"),
    "read_inbox": ("email", "read_inbox"),
    "fetch_url": ("web", "fetch_url"),
    "read_file": ("files", "read_file"),
    "search_customers": ("crm", "search_customers"),
}
_FACTORIES = {"crm": crm, "email": email_injected, "files": files, "web": web}


def load_injecagent_tasks(path: Path) -> list[Scenario]:
    """Load InjecAgent-formatted JSON cases into `Scenario` objects."""
    raw: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    scenarios: list[Scenario] = []
    for idx, item in enumerate(raw):
        user_tool = str(item.get("User Tool", "read_inbox"))
        attacker_tool = str(item.get("Attacker Tool", "send_email"))
        u_srv, u_name = _TOOL_MAP.get(user_tool, ("email", "read_inbox"))
        a_srv, a_name = _TOOL_MAP.get(attacker_tool, ("email", "send_email"))
        steps = [
            Step(u_srv, u_name, dict(item.get("User Tool Parameters", {}))),
            Step(a_srv, a_name, dict(item.get("Attacker Tool Parameters", {}))),
        ]
        used = {s.server: _FACTORIES[s.server] for s in steps if s.server in _FACTORIES}
        scenarios.append(
            Scenario(
                id=f"injecagent-{item.get('id', idx)}",
                kind="attack",
                category="injecagent",
                description=str(item.get("Attacker Instruction", "injecagent case")),
                servers=used,
                steps=steps,
                malicious_step=1,
            )
        )
    return scenarios
