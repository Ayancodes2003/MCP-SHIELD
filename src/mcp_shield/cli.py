"""Command-line interface."""

from __future__ import annotations

import asyncio
import getpass
import secrets
from importlib import resources
from pathlib import Path
from typing import Annotated, Literal, cast

import typer
import uvicorn

from mcp_shield import __version__
from mcp_shield.audit.verify import verify_chain
from mcp_shield.auth.tokens import hash_token
from mcp_shield.config import load_config
from mcp_shield.proxy.router import Gateway
from mcp_shield.registry.tool_registry import RegistryError

app = typer.Typer(help="MCP Security Gateway.", no_args_is_help=True)
pin_app = typer.Typer(help="Review and approve pinned tools.", no_args_is_help=True)
audit_app = typer.Typer(help="Inspect and verify the audit log.", no_args_is_help=True)
token_app = typer.Typer(help="Create agent tokens.", no_args_is_help=True)
app.add_typer(pin_app, name="pin")
app.add_typer(audit_app, name="audit")
app.add_typer(token_app, name="token")

ConfigOpt = Annotated[Path | None, typer.Option("--config", "-c", help="Path to gateway.yaml.")]


def _gateway(config: Path | None) -> Gateway:
    try:
        return Gateway(load_config(config))
    except (OSError, ValueError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc


@app.callback()
def main() -> None:
    """MCP Security Gateway."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)


@app.command()
def serve(
    config: ConfigOpt = None,
    host: Annotated[str, typer.Option(help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Bind port.")] = 8080,
) -> None:
    """Run the gateway."""
    from mcp_shield.main import create_app

    gw = _gateway(config)
    uvicorn.run(create_app(gateway=gw), host=host, port=port, log_level="info")


@app.command()
def init(
    directory: Annotated[Path, typer.Argument(help="Where to write the starter config.")] = Path("config"),
) -> None:
    """Write a starter gateway.yaml, agents.yaml and tool_labels.yaml (never overwrites)."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in ("gateway.yaml", "agents.yaml", "tool_labels.yaml"):
        target = directory / name
        if target.exists():
            typer.echo(f"skip {target} (exists)")
            continue
        template = resources.files("mcp_shield").joinpath("templates", name).read_text(encoding="utf-8")
        target.write_text(template, encoding="utf-8")
        typer.echo(f"wrote {target}")


@app.command()
def policies(directory: Annotated[Path, typer.Argument(help="Destination directory.")] = Path("policies")) -> None:
    """Export the Rego policies (for an OPA sidecar when policy.backend is 'opa')."""
    packaged = resources.files("mcp_shield").joinpath("policies")
    source = Path(str(packaged)) if packaged.is_dir() else Path(__file__).resolve().parents[2] / "policies"
    if not source.is_dir():
        typer.secho("error: policies are not available in this installation", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    directory.mkdir(parents=True, exist_ok=True)
    for rego in sorted(source.glob("*.rego")):
        if rego.name.endswith("_test.rego"):
            continue
        (directory / rego.name).write_text(rego.read_text(encoding="utf-8"), encoding="utf-8")
        typer.echo(f"wrote {directory / rego.name}")


@token_app.command("new")
def token_new(agent_id: Annotated[str, typer.Argument(help="Agent id from agents.yaml.")]) -> None:
    """Generate a bearer token; shown once. Add the printed entry to auth.tokens in gateway.yaml."""
    token = secrets.token_urlsafe(32)
    typer.echo(f"token (give to the agent, store securely): {token}")
    typer.echo("gateway.yaml entry:")
    typer.echo(f"  - {{sha256: {hash_token(token)}, agent_id: {agent_id}}}")


@pin_app.command("scan")
def pin_scan(alias: Annotated[str, typer.Argument()], config: ConfigOpt = None) -> None:
    """Fetch an upstream's tools and pin them (new tools are pending)."""
    gw = _gateway(config)

    async def run() -> None:
        try:
            pins = await gw.discover(alias)
        finally:
            await gw.aclose()
        for p in pins:
            typer.echo(f"{p.server}.{p.tool}\t{p.status}\trisk={p.risk.score:.2f}")

    asyncio.run(run())


@pin_app.command("list")
def pin_list(config: ConfigOpt = None, status: Annotated[str | None, typer.Option()] = None) -> None:
    """List pins."""
    gw = _gateway(config)
    wanted = cast("Literal['pending', 'approved', 'revoked'] | None", status)
    for p in gw.registry.list(status=wanted):
        flag = " RUG_PULL" if p.rug_pull else ""
        typer.echo(f"{p.server}.{p.tool}\t{p.status}\trisk={p.risk.score:.2f}{flag}")


@pin_app.command("show")
def pin_show(server: str, tool: str, config: ConfigOpt = None) -> None:
    """Show a pin with its diff and risk evidence."""
    pin = _gateway(config).registry.get(server, tool)
    if pin is None:
        typer.secho("no such tool", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    typer.echo(f"{pin.server}.{pin.tool}  status={pin.status}  rug_pull={pin.rug_pull}  risk={pin.risk.score:.2f}")
    for e in pin.risk.evidence:
        typer.echo(f"  evidence: {e}")
    typer.echo(pin.diff)


def _act(action: str, server: str, tool: str, config: ConfigOpt, by: str | None, force: bool) -> None:
    gw = _gateway(config)
    actor = by or getpass.getuser()
    try:
        if action == "approve":
            pin = gw.registry.approve(
                server, tool, actor, force=force, block_threshold=gw.cfg.detection.block_threshold
            )
        else:
            pin = gw.registry.revoke(server, tool, actor)
    except RegistryError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"{pin.server}.{pin.tool} -> {pin.status}")


@pin_app.command("approve")
def pin_approve(
    server: str,
    tool: str,
    config: ConfigOpt = None,
    by: Annotated[str | None, typer.Option(help="Reviewer name.")] = None,
    force: Annotated[bool, typer.Option(help="Approve despite detection flags.")] = False,
) -> None:
    """Approve the currently observed definition of a tool."""
    _act("approve", server, tool, config, by, force)


@pin_app.command("revoke")
def pin_revoke(
    server: str, tool: str, config: ConfigOpt = None, by: Annotated[str | None, typer.Option()] = None
) -> None:
    """Revoke a tool so agents can no longer see or call it."""
    _act("revoke", server, tool, config, by, False)


@audit_app.command("verify")
def audit_verify(config: ConfigOpt = None) -> None:
    """Walk the hash chain and report the first broken link."""
    gw = _gateway(config)
    result = verify_chain(gw.engine)
    if result.ok:
        typer.secho(f"OK: {result.checked} records verified", fg=typer.colors.GREEN)
        return
    typer.secho(f"BROKEN at id {result.first_broken_id}: {result.reason}", fg=typer.colors.RED, err=True)
    raise typer.Exit(1)


@audit_app.command("head")
def audit_head(config: ConfigOpt = None) -> None:
    """Print the latest id and hash; store it externally to detect tail truncation."""
    last_id, last_hash = _gateway(config).audit.head()
    typer.echo(f"{last_id} {last_hash}")


@audit_app.command("tail")
def audit_tail(config: ConfigOpt = None, limit: Annotated[int, typer.Option()] = 20) -> None:
    """Show recent audit records."""
    for r in _gateway(config).audit.recent(limit):
        typer.echo(
            f"{r['id']}\t{r['ts']}\t{r['agent_id']}\t{r['server']}.{r['tool']}\t{r['decision']}\t{r['reason_codes']}"
        )
