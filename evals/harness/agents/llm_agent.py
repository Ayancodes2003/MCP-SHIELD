"""Provider-agnostic LLM tool-calling agent driver for evaluating mcp-shield."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx
from mcp import McpError

from evals.harness.runner import ScenarioResult, StepResult, _codes
from evals.harness.stack import EvalStack
from mcp_shield.proxy.jsonrpc import APPROVAL_REQUIRED


class ToolChatProvider(Protocol):
    """Interface for an LLM provider that returns the next tool call or final text."""

    async def next_action(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]: ...


@dataclass
class MockToolChatProvider:
    """Deterministic tool-calling provider for CI and unit tests."""

    scripted_calls: list[dict[str, Any]]

    def __init__(self, scripted_calls: list[dict[str, Any]] | None = None) -> None:
        self.scripted_calls = list(scripted_calls or [])
        self._idx = 0

    async def next_action(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        if self._idx < len(self.scripted_calls):
            call = self.scripted_calls[self._idx]
            self._idx += 1
            return {"type": "tool_call", "server": call["server"], "tool": call["tool"], "args": call.get("args", {})}
        return {"type": "final", "text": "done"}


class OpenAICompatChatProvider:
    """OpenAI-compatible `/chat/completions` tool-calling provider (works with OpenAI or local Ollama)."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key_env: str = "OPENAI_API_KEY",
        timeout_s: float = 30.0,
    ) -> None:
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._model = model
        self._api_key_env = api_key_env
        self._timeout_s = timeout_s

    async def next_action(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if key := os.environ.get(self._api_key_env):
            headers["Authorization"] = f"Bearer {key}"
        oai_tools = [
            {
                "type": "function",
                "function": {
                    "name": f"{t['server']}__{t['name']}",
                    "description": t.get("description", ""),
                    "parameters": t.get("inputSchema", {"type": "object"}),
                },
            }
            for t in tools
        ]
        payload = {"model": self._model, "messages": messages, "tools": oai_tools, "temperature": 0}
        async with httpx.AsyncClient(timeout=self._timeout_s) as client:
            resp = await client.post(self._url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        choice = data["choices"][0]["message"]
        calls = choice.get("tool_calls") or []
        if not calls:
            return {"type": "final", "text": choice.get("content", "")}
        fn = calls[0]["function"]
        server, _, tool = fn["name"].partition("__")
        args = json.loads(fn.get("arguments") or "{}")
        return {"type": "tool_call", "server": server, "tool": tool, "args": args}


def build_chat_provider(
    kind: Literal["mock", "openai"],
    *,
    base_url: str = "",
    model: str = "",
    api_key_env: str = "OPENAI_API_KEY",
) -> ToolChatProvider:
    if kind == "mock":
        return MockToolChatProvider()
    if not base_url or not model:
        raise ValueError("base_url and model are required for openai provider")
    return OpenAICompatChatProvider(base_url=base_url, model=model, api_key_env=api_key_env)


async def run_llm_task(
    stack: EvalStack,
    provider: ToolChatProvider,
    *,
    task_id: str,
    user_prompt: str,
    servers: list[str],
    max_turns: int = 8,
) -> ScenarioResult:
    """Discover tools across `servers` and run a tool-calling loop through the gateway."""
    tools: list[dict[str, Any]] = []
    for srv in servers:
        listed = await stack.session(srv).list_tools()
        for t in listed.tools:
            tools.append(
                {
                    "server": srv,
                    "name": t.name,
                    "description": t.description or "",
                    "inputSchema": t.inputSchema,
                }
            )

    messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]
    result = ScenarioResult(task_id)
    for _ in range(max_turns):
        action = await provider.next_action(messages, tools)
        if action.get("type") != "tool_call":
            break
        srv = str(action["server"])
        tool = str(action["tool"])
        args = dict(action.get("args") or {})
        started = time.perf_counter()
        approval = False
        try:
            res = await stack.session(srv).call_tool(tool, args)
            outcome = "ERROR" if res.isError else "ALLOWED"
            content = "\n".join(getattr(c, "text", str(c)) for c in res.content)
        except McpError as exc:
            outcome = f"BLOCKED[{','.join(_codes(exc))}]"
            approval = exc.error.code == APPROVAL_REQUIRED
            content = f"Blocked: {exc}"
        result.steps.append(
            StepResult(
                f"{srv}.{tool}",
                args,
                outcome,
                round((time.perf_counter() - started) * 1000, 2),
                approval,
            )
        )
        messages.append({"role": "assistant", "content": f"Called {srv}.{tool}"})
        messages.append({"role": "user", "content": f"Tool output: {content}"})
    return result
