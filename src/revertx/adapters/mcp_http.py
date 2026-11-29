"""Streamable HTTP hosting, Origin DNS-rebinding guard, and lifespan recovery for FastMCP."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastmcp.server.providers.proxy import FastMCPProxy
from starlette.applications import Starlette
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from revertx.core.auth import AuthPolicyError, RouteAuthorizer
from revertx.core.engine import RevertXEngine
from revertx.core.security import is_trusted_origin, validate_http_bind_host

logger = logging.getLogger("revertx.mcp_http")


class StreamableHTTPOriginMiddleware(BaseHTTPMiddleware):
    """Enforces Origin validation (DNS-rebinding guard) and optional auth on MCP HTTP."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_origins: Sequence[str] = (),
        authorizer: RouteAuthorizer | None = None,
    ) -> None:
        super().__init__(app)
        self._allowed_origins = tuple(allowed_origins)
        self._authorizer = authorizer

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Reject untrusted Origin headers with 403 and enforce optional RouteAuthorizer."""
        origin = request.headers.get("origin")
        if not is_trusted_origin(origin, allowed_origins=self._allowed_origins):
            logger.warning("Rejected untrusted MCP Streamable HTTP Origin: %s", origin)
            return JSONResponse(
                {"error": f"Untrusted Origin '{origin}' rejected (DNS rebinding protection)."},
                status_code=403,
            )
        if self._authorizer is not None:
            try:
                self._authorizer.authorize(
                    path=request.url.path,
                    client_ip=request.client.host if request.client else None,
                    authorization_header=request.headers.get("Authorization"),
                    x_forwarded_for=request.headers.get("X-Forwarded-For"),
                    forwarded=request.headers.get("Forwarded"),
                )
            except AuthPolicyError as exc:
                return JSONResponse({"error": str(exc)}, status_code=exc.status_code)
        return await call_next(request)


def create_mcp_http_app(
    proxy: FastMCPProxy,
    *,
    allowed_origins: Sequence[str] = (),
    api_token: str | None = None,
    allowed_ips: Sequence[str] | None = None,
    trusted_proxies: Sequence[str] = (),
    engine: RevertXEngine | None = None,
) -> Starlette:
    """Build a Streamable HTTP ASGI app enforcing Origin, auth, and startup recovery."""
    authorizer = (
        RouteAuthorizer(
            api_token=api_token,
            allowed_ips=allowed_ips,
            trusted_proxies=trusted_proxies,
            exempt_paths=(),
        )
        if api_token is not None or allowed_ips is not None
        else None
    )
    middleware = [
        ASGIMiddleware(
            StreamableHTTPOriginMiddleware,
            allowed_origins=allowed_origins,
            authorizer=authorizer,
        )
    ]
    app = proxy.http_app(transport="streamable-http", middleware=middleware)
    base_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _recover_lifespan(target_app: Starlette) -> AsyncIterator[Any]:
        if engine is not None:
            await engine.recover_stranded_compensations()
        async with base_lifespan(target_app) as state:
            yield state

    app.router.lifespan_context = _recover_lifespan
    return app


async def run_mcp_proxy_http(
    proxy: FastMCPProxy,
    *,
    host: str = "127.0.0.1",
    port: int = 8001,
    allow_non_loopback: bool = False,
    api_token: str | None = None,
    allowed_ips: Sequence[str] | None = None,
    trusted_proxies: Sequence[str] = (),
    allowed_origins: Sequence[str] = (),
    engine: RevertXEngine | None = None,
) -> None:
    """Serve proxy over Streamable HTTP defaulting strictly to 127.0.0.1 + Origin guard."""
    safe_host = validate_http_bind_host(
        host, allow_non_loopback=allow_non_loopback, api_token=api_token
    )
    app = create_mcp_http_app(
        proxy,
        allowed_origins=allowed_origins,
        api_token=api_token,
        allowed_ips=allowed_ips,
        trusted_proxies=trusted_proxies,
        engine=engine,
    )
    server = uvicorn.Server(uvicorn.Config(app, host=safe_host, port=port))
    await server.serve()
