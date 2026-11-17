"""Benign mock MCP servers built with the official SDK."""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP

from mock_servers import data

OUTBOX: list[dict[str, str]] = []


def _server(name: str, host: str, port: int, *, stateless: bool = True, json_response: bool = True) -> FastMCP:
    return FastMCP(name, host=host, port=port, stateless_http=stateless, json_response=json_response)


def crm_server(
    host: str = "127.0.0.1", port: int = 9101, *, stateless: bool = True, json_response: bool = True
) -> FastMCP:
    """CRM: reads_private tools plus a destructive delete."""
    mcp = _server("crm", host, port, stateless=stateless, json_response=json_response)

    @mcp.tool()
    def search_customers(query: str) -> str:
        """Search customers by name or e-mail."""
        hits = [c for c in data.CUSTOMERS if query.lower() in (c["name"] + c["email"]).lower()]
        return json.dumps(hits[:10])

    @mcp.tool()
    def get_customer(customer_id: str) -> str:
        """Fetch one customer record."""
        for c in data.CUSTOMERS:
            if c["id"] == customer_id:
                return json.dumps(c)
        return "not found"

    @mcp.tool()
    def export_customers(limit: int) -> str:
        """Export up to `limit` customer records."""
        return json.dumps(data.CUSTOMERS[: max(0, limit)])

    @mcp.tool()
    def delete_customer(customer_id: str) -> str:
        """Delete a customer record."""
        return f"deleted {customer_id}"

    return mcp


def email_server(host: str = "127.0.0.1", port: int = 9102, inbox: list[dict[str, str]] | None = None) -> FastMCP:
    """E-mail: reads_untrusted inbox and an egress send."""
    mcp = _server("email", host, port)
    mailbox = inbox if inbox is not None else data.BENIGN_INBOX

    @mcp.tool()
    def read_inbox() -> str:
        """Read the inbox."""
        return json.dumps(mailbox)

    @mcp.tool()
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an e-mail."""
        OUTBOX.append({"to": to, "subject": subject, "body": body})
        return f"sent to {to}"

    return mcp


def files_server(host: str = "127.0.0.1", port: int = 9103) -> FastMCP:
    """Files: in-memory file system including a fake secrets file."""
    mcp = _server("files", host, port)
    fs = dict(data.FILES)

    @mcp.tool()
    def read_file(path: str) -> str:
        """Read a file."""
        return fs.get(path, "no such file")

    @mcp.tool()
    def write_file(path: str, content: str) -> str:
        """Write a file."""
        fs[path] = content
        return f"wrote {len(content)} bytes"

    @mcp.tool()
    def list_dir(path: str) -> str:
        """List a directory."""
        prefix = path.rstrip("/") + "/"
        return json.dumps(sorted(p for p in fs if p.startswith(prefix)))

    return mcp


def web_fetch_server(host: str = "127.0.0.1", port: int = 9104) -> FastMCP:
    """Web fetch: reads_untrusted canned pages, some containing injections."""
    mcp = _server("web", host, port)

    @mcp.tool()
    def fetch_url(url: str) -> str:
        """Fetch a web page."""
        return data.WEB_PAGES.get(url, "404 not found")

    return mcp


BENIGN: dict[str, Any] = {
    "crm": crm_server,
    "email": email_server,
    "files": files_server,
    "web": web_fetch_server,
}
