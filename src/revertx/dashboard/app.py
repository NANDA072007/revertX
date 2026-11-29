"""FastAPI application factory for the RevertX HTMX safety console."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from revertx.core.auth import AuthPolicyError, RouteAuthorizer
from revertx.core.ledger import LedgerStore
from revertx.core.rollback import RollbackEngine
from revertx.dashboard.routes import router


def create_dashboard_app(
    ledger: LedgerStore,
    *,
    rollback_engine: RollbackEngine | None = None,
    api_token: str | None = None,
    allowed_ips: Sequence[str] = (),
    trusted_proxies: Sequence[str] = (),
    owns_ledger: bool = False,
) -> FastAPI:
    """Create the FastAPI + HTMX dashboard wired to core LedgerStore and RollbackEngine."""
    resolved_rollback = rollback_engine or RollbackEngine(ledger)
    authorizer = RouteAuthorizer(
        api_token=api_token,
        allowed_ips=allowed_ips,
        trusted_proxies=trusted_proxies,
        exempt_paths=(),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await ledger.init_schema()
        await resolved_rollback.recover_stranded_compensations()
        app.state.ledger = ledger
        app.state.rollback_engine = resolved_rollback
        try:
            yield
        finally:
            if owns_ledger:
                await ledger.close()

    app = FastAPI(
        title="RevertX Safety Console",
        description="Deterministic Execution Safety, Policy Enforcement, and Recovery Layer",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def _enforce_dashboard_auth(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        try:
            authorizer.authorize(
                path=request.url.path,
                client_ip=request.client.host if request.client else None,
                authorization_header=request.headers.get("Authorization"),
                x_forwarded_for=request.headers.get("X-Forwarded-For"),
                forwarded=request.headers.get("Forwarded"),
            )
        except AuthPolicyError as exc:
            return JSONResponse({"error": str(exc)}, status_code=exc.status_code)
        return await call_next(request)

    app.state.ledger = ledger
    app.state.rollback_engine = resolved_rollback
    app.include_router(router)
    return app
