"""The ASGI app: /health, /v1 (REST), /mcp (MCP), / (portal)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets

import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from . import __version__, api, mcp_server, web
from .config import Config
from .context import Context

log = logging.getLogger("mayfly")


def create_app(cfg: Config | None = None, ctx: Context | None = None, background: bool = True) -> Starlette:
    cfg = cfg or Config.load()
    ctx = ctx or Context.build(cfg)
    mcp_app = mcp_server.build(ctx).http_app(path="/mcp")

    async def health(request):
        # Unauthenticated on purpose (kubelet probes, Gatus): reveals nothing
        # beyond "up". ?deep=1 also checks the shared Postgres, for Gatus;
        # liveness uses the plain form so a Postgres outage never restarts us.
        body = {"status": "ok", "version": __version__}
        if request.query_params.get("deep") and ctx.core.pg:
            try:
                await ctx.core.pg.ping()
                body["database"] = "ok"
            except Exception:
                body.update(status="degraded", database="unreachable")
                return JSONResponse(body, status_code=503)
        return JSONResponse(body)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        tasks = []
        if background:
            tasks = [asyncio.create_task(ctx.core.run()), asyncio.create_task(ctx.hub.run())]
        async with mcp_app.lifespan(app):
            try:
                yield
            finally:
                for t in tasks:
                    t.cancel()

    session_key = cfg.secrets.session_key
    if not session_key:
        log.warning("MAYFLY_SESSION_KEY is unset: portal sessions won't survive a restart")
        session_key = secrets.token_hex(32)

    app = Starlette(
        routes=[
            Route("/health", health),
            Mount("/v1", routes=api.routes(ctx)),
            *web.routes(ctx),
            Mount("/", app=mcp_app),
        ],
        middleware=[
            Middleware(
                SessionMiddleware,
                secret_key=session_key,
                session_cookie="mayfly_session",
                max_age=cfg.auth.session_max_age,
                same_site="lax",
                https_only=cfg.public_url.startswith("https://"),
            )
        ],
        lifespan=lifespan,
    )
    app.state.ctx = ctx
    return app


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # The provisioning loop polls the API every few seconds; one log line per
    # request would bury everything else.
    for noisy in ("httpx", "httpx2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    # Not MAYFLY_PORT: Kubernetes service links set that to tcp://... for a
    # Service named mayfly.
    uvicorn.run(
        create_app(),
        host=os.environ.get("MAYFLY_LISTEN_HOST", "0.0.0.0"),
        port=int(os.environ.get("MAYFLY_LISTEN_PORT", "8000")),
        proxy_headers=True,
        forwarded_allow_ips="*",
        log_level="info",
    )
