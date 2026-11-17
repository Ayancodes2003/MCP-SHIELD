"""Remaining CLI commands: policies export and serve."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from mcp_shield.cli import app
from tests.conftest import AGENTS


def test_policies_export(tmp_path: Path) -> None:
    out = CliRunner().invoke(app, ["policies", str(tmp_path / "p")])
    assert out.exit_code == 0
    written = sorted(p.name for p in (tmp_path / "p").iterdir())
    assert written == ["base.rego", "taint.rego", "tools.rego"]  # test files are not exported


def test_serve_builds_gateway_and_runs_uvicorn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "agents.yaml").write_text(yaml.safe_dump(AGENTS))
    (tmp_path / "tool_labels.yaml").write_text("{}\n")
    cfg = tmp_path / "gateway.yaml"
    cfg.write_text(yaml.safe_dump({"database_url": f"sqlite:///{tmp_path / 's.db'}"}))
    captured: dict[str, Any] = {}
    monkeypatch.setattr("mcp_shield.cli.uvicorn.run", lambda app_, **kw: captured.update(app=app_, **kw))
    result = CliRunner().invoke(app, ["serve", "-c", str(cfg), "--port", "9999", "--host", "127.0.0.1"])
    assert result.exit_code == 0
    assert captured["port"] == 9999 and captured["host"] == "127.0.0.1" and captured["app"].title == "mcp-shield"
