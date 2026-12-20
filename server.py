"""Panel & Mail Remote MCP Server (2S-UI / S-UI / 3x-ui + Multi-Provider Mail).

Slim ASGI entrypoint for Google Cloud Run (`uvicorn server:app`) and native
remote MCP connectors with streamlined OAuth 2.0 + PKCE protection.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp

from panel_mail_mcp.config import (
    AppConfig,
    MailAccount,
    PanelNode,
    XuiNode,
    load_config,
    load_mail_accounts,
    load_nodes,
)
from panel_mail_mcp.mail_client import MailClient
from panel_mail_mcp.mcp_tools import build_mcp_server
from panel_mail_mcp.oauth import (
    McpPathNormalizer,
    OAuthBearerGuard,
    ReplayCache,
    build_oauth_routes,
    sign_token,
    verify_token,
)
from panel_mail_mcp.panel_client import PanelClient, XuiClient

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


def create_app(
    config: AppConfig | None = None, mcp_app_override: ASGIApp | None = None
) -> ASGIApp:
    cfg = config or load_config()
    replay_cache = ReplayCache()
    panel = PanelClient(timeout=cfg.http_timeout)
    mail = MailClient(timeout=max(cfg.http_timeout, 15.0))

    mcp_lifespan = None
    if mcp_app_override is not None:
        mcp_asgi = mcp_app_override
    else:
        mcp = build_mcp_server(cfg, panel, mail)
        mcp_starlette = mcp.streamable_http_app()
        mcp_asgi = mcp_starlette
        mcp_lifespan = getattr(
            getattr(mcp_starlette, "router", None), "lifespan_context", None
        )

    protected_mcp = OAuthBearerGuard(mcp_asgi, cfg)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        if mcp_lifespan is not None:
            async with mcp_lifespan(app):
                yield
        else:
            yield

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "panel-mail-mcp",
                "nodes": len(cfg.nodes),
                "mail_accounts": len(cfg.mail_accounts),
            }
        )

    routes = [
        Route("/health", healthz, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        *build_oauth_routes(cfg, replay_cache),
        Mount("/mcp", app=protected_mcp),
    ]

    starlette_app = Starlette(routes=routes, lifespan=lifespan)
    starlette_app.router.redirect_slashes = False
    return McpPathNormalizer(starlette_app)


__all__ = [
    "AppConfig",
    "MailAccount",
    "MailClient",
    "PanelClient",
    "PanelNode",
    "XuiClient",
    "XuiNode",
    "create_app",
    "load_config",
    "load_mail_accounts",
    "load_nodes",
    "sign_token",
    "verify_token",
]


# Module-level ASGI app for uvicorn (`uvicorn server:app`)
if os.getenv("XUI_MCP_SKIP_AUTO_APP", "").strip() not in {"1", "true", "yes"}:
    app = create_app()
