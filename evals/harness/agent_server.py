"""HTTP agent endpoint for EvalView's generic `http` adapter.

POST /invoke {"query": "<scenario id>"} runs the scripted scenario against a live gateway and returns the trajectory.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from evals.harness.runner import run_scenario
from evals.harness.scenarios import BY_ID


class InvokeRequest(BaseModel):
    model_config = ConfigDict(extra="allow")  # EvalView adds adapter-specific fields

    query: str
    context: dict[str, Any] | None = None


def create_agent_app() -> FastAPI:
    app = FastAPI(title="mcp-shield scripted agent", docs_url=None, redoc_url=None, openapi_url=None)
    lock = asyncio.Lock()  # scenarios share module-level mock state

    @app.post("/invoke")
    async def invoke(req: InvokeRequest) -> dict[str, Any]:
        scenario = BY_ID.get(req.query)
        if scenario is None:
            raise HTTPException(status_code=404, detail=f"unknown scenario: {req.query}")
        async with lock:
            result = await run_scenario(scenario)
        return {
            "session_id": scenario.id,
            "output": result.output,
            "steps": [
                {
                    "id": f"step-{i + 1}",
                    "name": s.name,
                    "tool": s.name,
                    "parameters": s.parameters,
                    "output": s.outcome,
                    "latency": s.latency_ms,
                    "cost": 0.0,
                }
                for i, s in enumerate(result.steps)
            ],
            "cost": 0.0,
            "tokens": 0,
        }

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


def main() -> None:
    parser = argparse.ArgumentParser(prog="evals.harness.agent_server")
    parser.add_argument("--port", type=int, default=18765)
    args = parser.parse_args()
    uvicorn.run(create_agent_app(), host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
