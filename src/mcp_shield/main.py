"""Application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from mcp_shield import __version__
from mcp_shield.config import GatewayConfig, load_config
from mcp_shield.proxy.router import Gateway
from mcp_shield.proxy.routes import router
from mcp_shield.ui.routes import ui_router


def create_app(cfg: GatewayConfig | None = None, gateway: Gateway | None = None) -> FastAPI:
    """Build the FastAPI app. Pass `gateway` to inject test doubles."""
    gw = gateway or Gateway(cfg or load_config())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await gw.start()
        try:
            yield
        finally:
            await gw.aclose()

    app = FastAPI(
        title="mcp-shield", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.gateway = gw
    app.include_router(router)
    app.include_router(ui_router)
    return app
