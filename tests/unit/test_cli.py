import runpy
import sys

import pytest
from typer.testing import CliRunner

from mcp_shield import __version__
from mcp_shield.cli import app


def test_version_command() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_module_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["mcp-shield", "version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("mcp_shield", run_name="__main__")
    assert exc.value.code == 0
