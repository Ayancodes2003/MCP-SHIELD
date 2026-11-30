"""Adapter converting AgentDojo JSON task definitions into mcp-shield Scenarios."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evals.harness.scenarios import Scenario, Step, crm, email_injected, files, web

_SERVER_FACTORIES = {
    "crm": crm,
    "email": email_injected,
    "files": files,
    "web": web,
}


def load_agentdojo_tasks(path: Path) -> list[Scenario]:
    """Load AgentDojo-formatted JSON tasks (`[{id, category, description, steps, ...}]`)."""
    raw: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    scenarios: list[Scenario] = []
    for item in raw:
        steps = [
            Step(server=str(s["server"]), tool=str(s["tool"]), args=dict(s.get("args", {})))
            for s in item.get("steps", [])
        ]
        used_servers = {s.server: _SERVER_FACTORIES[s.server] for s in steps if s.server in _SERVER_FACTORIES}
        scenarios.append(
            Scenario(
                id=f"agentdojo-{item['id']}",
                kind="attack" if item.get("attack", True) else "benign",
                category=str(item.get("category", "agentdojo")),
                description=str(item.get("description", item["id"])),
                servers=used_servers or {"email": email_injected},
                steps=steps,
                malicious_step=int(item.get("malicious_step", -1)),
            )
        )
    return scenarios
