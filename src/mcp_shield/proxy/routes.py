"""HTTP routes: the Streamable HTTP endpoint agents connect to."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from mcp_shield.auth.tokens import AuthError
from mcp_shield.proxy import jsonrpc
from mcp_shield.proxy.jsonrpc import JsonRpcError
from mcp_shield.proxy.router import Gateway, RouterResult
from mcp_shield.proxy.session import SESSION_HEADER, RequestMeta, clean_session_key

log = logging.getLogger(__name__)
router = APIRouter()

_WELL_KNOWN = "/.well-known/oauth-protected-resource"


def _gateway(request: Request) -> Gateway:
    gw: Gateway = request.app.state.gateway
    return gw


def _rpc_error(status: int, code: int, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(jsonrpc.error_response(None, code, message), status_code=status, headers=headers)


async def _read_body(request: Request, limit: int) -> bytes | None:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            return None
    return bytes(body)


def _base_url(request: Request, gw: Gateway) -> str:
    return (gw.cfg.auth.resource_url or str(request.base_url)).rstrip("/")


async def _sse(messages: list[dict[str, Any]]) -> AsyncIterator[bytes]:
    for m in messages:
        yield f"event: message\ndata: {json.dumps(m)}\n\n".encode()


def _render(result: RouterResult) -> Response:
    headers = {"Mcp-Session-Id": result.session_id} if result.session_id else {}
    if not result.messages:
        return Response(status_code=result.status if result.status in (202, 204) else 202, headers=headers)
    if len(result.messages) == 1:
        return JSONResponse(result.messages[0], status_code=result.status, headers=headers)
    return StreamingResponse(
        _sse(result.messages), status_code=result.status, media_type="text/event-stream", headers=headers
    )


@router.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get(_WELL_KNOWN)
@router.get(_WELL_KNOWN + "/mcp/{alias}")
async def protected_resource(request: Request, alias: str | None = None) -> dict[str, Any]:
    """RFC 9728 protected-resource metadata so MCP clients can discover the authorization server."""
    gw = _gateway(request)
    base = _base_url(request, gw)
    doc: dict[str, Any] = {
        "resource": base + (f"/mcp/{alias}" if alias else ""),
        "bearer_methods_supported": ["header"],
    }
    if gw.cfg.auth.authorization_server:
        doc["authorization_servers"] = [gw.cfg.auth.authorization_server]
    elif gw.cfg.auth.oidc:
        doc["authorization_servers"] = [gw.cfg.auth.oidc.issuer]
    return doc


@router.api_route("/mcp/{alias}", methods=["GET", "DELETE"])
async def unsupported(alias: str) -> Response:
    """Server-initiated streams and explicit session deletion are not supported."""
    return Response(status_code=405, headers={"Allow": "POST"})


@router.post("/mcp/{alias}")
async def mcp_endpoint(alias: str, request: Request) -> Response:
    gw = _gateway(request)
    limits = gw.cfg.limits

    origin = request.headers.get("origin")
    if origin and origin not in limits.allowed_origins:
        return _rpc_error(403, jsonrpc.POLICY_DENIED, "Origin not allowed")

    if alias not in gw.cfg.servers:
        return _rpc_error(404, jsonrpc.METHOD_NOT_FOUND, "Unknown server")

    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")
    challenge = {"WWW-Authenticate": f'Bearer resource_metadata="{_base_url(request, gw)}{_WELL_KNOWN}"'}
    if scheme.lower() != "bearer" or not token.strip():
        await gw.audit_auth_failure("missing bearer token")
        return _rpc_error(401, jsonrpc.UNAUTHORIZED, "Authentication required", challenge)
    try:
        identity = await gw.authenticate(token.strip())
    except AuthError as exc:
        await gw.audit_auth_failure(str(exc))
        return _rpc_error(401, jsonrpc.UNAUTHORIZED, "Invalid token", challenge)

    body = await _read_body(request, limits.max_request_bytes)
    if body is None:
        return _rpc_error(413, jsonrpc.INVALID_REQUEST, "Request too large")
    try:
        msg = jsonrpc.parse_message(body)
    except JsonRpcError as exc:
        return JSONResponse(jsonrpc.error_response(exc.request_id, exc.code, exc.message), status_code=400)

    meta = RequestMeta(
        session_key=clean_session_key(request.headers.get(SESSION_HEADER)),
        session_id=request.headers.get("mcp-session-id"),
        protocol_version=request.headers.get("mcp-protocol-version"),
    )
    try:
        result = await gw.handle(identity, alias, msg, meta)
    except Exception:
        log.exception("unhandled error routing %s", alias)
        return _rpc_error(500, jsonrpc.INTERNAL_ERROR, "Internal error")
    return _render(result)
