"""JSON-RPC 2.0 parsing and error construction."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
# Implementation-defined server errors (-32000..-32099)
POLICY_DENIED = -32001
APPROVAL_REQUIRED = -32002
RATE_LIMITED = -32003
UNAUTHORIZED = -32004

JsonId = str | int | None


class JsonRpcError(Exception):
    """Raised for malformed JSON-RPC input; carries the error object to return."""

    def __init__(self, code: int, message: str, request_id: JsonId = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.request_id = request_id


class JsonRpcMessage(BaseModel):
    """A single client-to-server JSON-RPC message (request, notification or response)."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: str
    method: str | None = None
    params: dict[str, Any] | None = None
    id: str | int | None = None
    result: Any = None
    error: dict[str, Any] | None = None

    @property
    def is_request(self) -> bool:
        return self.method is not None and "id" in self.model_fields_set

    @property
    def is_notification(self) -> bool:
        return self.method is not None and "id" not in self.model_fields_set

    @property
    def is_response(self) -> bool:
        return self.method is None


def parse_message(body: bytes) -> JsonRpcMessage:
    """Parse and validate a request body; batches are rejected (removed from MCP in 2025-06-18)."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise JsonRpcError(PARSE_ERROR, "Parse error") from exc
    if isinstance(data, list):
        raise JsonRpcError(INVALID_REQUEST, "Batch requests are not supported")
    if not isinstance(data, dict):
        raise JsonRpcError(INVALID_REQUEST, "Request must be a JSON object")
    raw_id = data.get("id")
    request_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None
    if "id" in data and request_id is None:
        raise JsonRpcError(INVALID_REQUEST, "id must be a string or integer")
    try:
        msg = JsonRpcMessage.model_validate(data)
    except ValidationError as exc:
        raise JsonRpcError(INVALID_REQUEST, "Invalid request", request_id) from exc
    if msg.jsonrpc != "2.0":
        raise JsonRpcError(INVALID_REQUEST, "jsonrpc must be '2.0'", request_id)
    if msg.method is None and msg.result is None and msg.error is None:
        raise JsonRpcError(INVALID_REQUEST, "Missing method", request_id)
    return msg


def error_response(request_id: JsonId, code: int, message: str, data: Any = None) -> dict[str, Any]:
    """Build a JSON-RPC error response object."""
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def result_response(request_id: JsonId, result: Any) -> dict[str, Any]:
    """Build a JSON-RPC success response object."""
    return {"jsonrpc": "2.0", "id": request_id, "result": result}
