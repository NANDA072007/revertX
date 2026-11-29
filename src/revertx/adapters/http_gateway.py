"""FastAPI HTTP reverse proxy adapter delegating REST writes to RevertXEngine."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from revertx.core.approvals import process_telegram_webhook_update
from revertx.core.auth import AuthPolicyError, RouteAuthorizer
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import (
    ApprovalTimeoutError,
    PolicyViolationError,
    RevertXError,
    RollbackError,
    SnapshotCaptureError,
)
from revertx.core.http_proxy import HttpRouteRule, match_http_route
from revertx.core.ledger import LedgerStore
from revertx.core.security import (
    reject_spoofed_proxy_headers,
    validate_outbound_url,
    validate_safe_http_path,
    validate_tool_arguments,
)

logger = logging.getLogger("revertx.http_gateway")


def create_http_gateway_app(
    *,
    ledger: LedgerStore,
    engine: RevertXEngine,
    upstream_client: httpx.AsyncClient,
    routes: Sequence[HttpRouteRule],
    webhook_secret: str | None = None,
    allowed_telegram_users: Sequence[str] = (),
    expected_telegram_chat_id: str | None = None,
    bot_token: str | None = None,
    telegram_http_client: httpx.AsyncClient | None = None,
    api_token: str | None = None,
    allowed_ips: Sequence[str] = (),
    trusted_proxies: Sequence[str] = (),
    allow_local_upstream: bool = False,
    owns_resources: bool = False,
) -> FastAPI:
    """Create a FastAPI reverse proxy enforcing auth, SSRF checks, and RevertXEngine."""
    authorizer = RouteAuthorizer(
        api_token=api_token,
        allowed_ips=allowed_ips,
        trusted_proxies=trusted_proxies,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await ledger.init_schema()
        await engine.recover_stranded_compensations()
        try:
            yield
        finally:
            if owns_resources:
                await upstream_client.aclose()
                await ledger.close()

    app = FastAPI(title="RevertX HTTP Safety Gateway", lifespan=lifespan)

    @app.middleware("http")
    async def _enforce_auth(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        peer_ip = request.client.host if request.client else None
        try:
            authorizer.authorize(
                path=request.url.path,
                client_ip=peer_ip,
                authorization_header=request.headers.get("Authorization"),
                x_forwarded_for=request.headers.get("X-Forwarded-For"),
                forwarded=request.headers.get("Forwarded"),
            )
            reject_spoofed_proxy_headers(
                dict(request.headers),
                from_trusted_proxy=authorizer.is_trusted_proxy(peer_ip),
            )
            validate_safe_http_path(request.url.path)
        except AuthPolicyError as exc:
            logger.warning("Gateway auth rejected path=%s error=%s", request.url.path, exc)
            return JSONResponse({"error": str(exc)}, status_code=exc.status_code)
        except PolicyViolationError as exc:
            logger.warning("Gateway security rejected path=%s error=%s", request.url.path, exc)
            return JSONResponse({"error": str(exc)}, status_code=403)
        return await call_next(request)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/rollback/{run_id}")
    async def rollback_endpoint(run_id: str) -> JSONResponse:
        report = await engine.rollback_run(run_id, raise_on_failure=False)
        return JSONResponse(report.model_dump(mode="json"))

    @app.post("/webhooks/telegram")
    async def telegram_webhook(request: Request) -> JSONResponse:
        payload: dict[str, Any] = await request.json()
        try:
            resolved = await process_telegram_webhook_update(
                ledger,
                payload,
                secret_token_header=request.headers.get("X-Telegram-Bot-Api-Secret-Token"),
                expected_secret_token=webhook_secret,
                allowed_user_ids=allowed_telegram_users,
                expected_chat_id=expected_telegram_chat_id,
                bot_token=bot_token,
                http_client=telegram_http_client,
            )
        except PolicyViolationError as exc:
            logger.warning("Rejected Telegram webhook update: %s", exc)
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ApprovalTimeoutError as exc:
            logger.info("Expired Telegram webhook update: %s", exc)
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        dec = resolved.decision.value if resolved else "IGNORED"
        return JSONResponse({"ok": True, "decision": dec})

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def proxy_request(request: Request, full_path: str) -> Response:
        req_path = "/" + full_path.lstrip("/")
        if request.method == "GET":
            try:
                validate_tool_arguments("http_get", dict(request.query_params))
                resp = await upstream_client.get(
                    req_path,
                    params=dict(request.query_params),
                    timeout=15.0,
                    follow_redirects=False,
                )
                if resp.is_redirect and "location" in resp.headers:
                    validate_outbound_url(
                        resp.headers["location"], allow_private=allow_local_upstream
                    )
            except PolicyViolationError as exc:
                logger.warning("Gateway GET SSRF/input blocked path=%s: %s", req_path, exc)
                return JSONResponse({"error": str(exc)}, status_code=403)
            except httpx.HTTPError as exc:
                logger.error("Gateway GET upstream error path=%s: %s", req_path, exc)
                return JSONResponse({"error": str(exc), "type": "UpstreamError"}, status_code=502)
            return Response(
                content=resp.content,
                status_code=resp.status_code,
                media_type=resp.headers.get("content-type"),
            )

        matched, path_params = match_http_route(routes, request.method, req_path)
        if matched is None:
            return JSONResponse({"error": f"Unclassified route {request.method} {req_path}."}, 403)
        raw_body = await request.body()
        try:
            body_data: dict[str, Any] = await request.json() if raw_body else {}
        except ValueError:
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)

        run_id = request.headers.get("X-RevertX-Run-Id") or str(uuid4())

        async def _forward(_tool: str, _args: dict[str, Any]) -> httpx.Response:
            resp = await upstream_client.request(
                request.method,
                req_path,
                json=body_data if raw_body else None,
                timeout=15.0,
                follow_redirects=False,
            )
            if resp.is_redirect and "location" in resp.headers:
                validate_outbound_url(
                    resp.headers["location"], allow_private=allow_local_upstream
                )
            if resp.status_code >= 400:
                raise httpx.HTTPStatusError(
                    f"HTTP {resp.status_code}", request=resp.request, response=resp
                )
            return resp

        try:
            step, up_resp = await engine.execute_tool(
                run_id=run_id,
                tool_name=matched.tool_name,
                arguments={**body_data, **path_params},
                executor=_forward,
                agent_name="http-gateway-client",
                parent_step_id=request.headers.get("X-RevertX-Parent-Step-Id"),
            )
        except RollbackError as exc:
            logger.error("Gateway rollback error run_id=%s: %s", run_id, exc)
            return JSONResponse({"error": str(exc), "type": "RollbackError"}, status_code=409)
        except SnapshotCaptureError as exc:
            logger.error("Gateway snapshot error run_id=%s: %s", run_id, exc)
            return JSONResponse({"error": str(exc), "type": "SnapshotCaptureError"}, 502)
        except RevertXError as exc:
            logger.warning("Gateway policy block run_id=%s: %s", run_id, exc)
            return JSONResponse({"error": str(exc), "type": type(exc).__name__}, status_code=403)
        except httpx.HTTPError as exc:
            logger.error("Gateway upstream error run_id=%s: %s", run_id, exc)
            return JSONResponse({"error": str(exc), "type": "UpstreamError"}, status_code=502)
        return Response(
            content=up_resp.content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type"),
            headers={"X-RevertX-Run-Id": run_id, "X-RevertX-Step-Id": step.step_id},
        )

    return app
