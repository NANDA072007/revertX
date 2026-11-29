"""Framework-agnostic HTTP route matching, ETag/SHA-256 OCC snapshots, and compensators."""

from __future__ import annotations

import hashlib
import re
import ssl
from collections.abc import AsyncIterator, Iterable, Sequence
from typing import Any, Literal

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend
from pydantic import BaseModel, Field

from revertx.core.exceptions import OCCConflictError, SnapshotCaptureError
from revertx.core.models import SnapshotData, compute_state_hash
from revertx.core.rollback import CompensatorHandler
from revertx.core.security import resolve_and_validate_host, validate_outbound_url

SocketOption = (
    tuple[int, int, int]
    | tuple[int, int, bytes | bytearray]
    | tuple[int, int, None, int]
)


class PinnedIPNetworkBackend(httpcore.AsyncNetworkBackend):
    """Async network backend validating DNS once and pinning TCP connects to that IP."""

    def __init__(self, *, allow_private: bool = False) -> None:
        self._inner = AutoBackend()
        self._allow_private = allow_private

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        """Resolve host via DNS, block non-public IPs, and connect directly to pinned IP."""
        validated_ips = await resolve_and_validate_host(
            host, port, allow_private=self._allow_private
        )
        return await self._inner.connect_tcp(
            validated_ips[0],
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        """Reject unix-domain socket connections when SSRF protection is enabled."""
        if not self._allow_private:
            raise PermissionError("Unix socket connections blocked by SSRF guard.")
        return await self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds: float) -> None:
        """Delegate async sleep to inner httpcore backend."""
        await self._inner.sleep(seconds)


class _CoreResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        if hasattr(self._stream, "aclose"):
            await self._stream.aclose()


class SSRFSafeAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport using PinnedIPNetworkBackend to prevent DNS rebinding."""

    def __init__(
        self,
        *,
        allow_private: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.backend = PinnedIPNetworkBackend(allow_private=allow_private)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context or ssl.create_default_context(),
            network_backend=self.backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Execute outbound HTTP request through the DNS-pinned connection pool."""
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        core_resp = await self._pool.handle_async_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreResponseStream(core_resp.stream),
            extensions=core_resp.extensions,
        )

    async def aclose(self) -> None:
        """Close the underlying httpcore connection pool."""
        await self._pool.aclose()


def create_ssrf_safe_httpx_client(
    *,
    base_url: str = "",
    allow_private: bool = False,
    timeout: httpx.Timeout | float = 15.0,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient protected against SSRF and DNS rebinding."""
    resolved_timeout = (
        timeout
        if isinstance(timeout, httpx.Timeout)
        else httpx.Timeout(timeout, connect=5.0)
    )
    return httpx.AsyncClient(
        base_url=base_url,
        transport=SSRFSafeAsyncTransport(allow_private=allow_private),
        timeout=resolved_timeout,
        follow_redirects=False,
    )


class HttpRouteRule(BaseModel):
    """Maps an HTTP method + path template to a RevertX policy tool and snapshot endpoint."""

    method: str
    path_pattern: str
    tool_name: str
    snapshot_path: str
    compensate_method: str | None = None
    compensate_path: str | None = None
    compensate_body_keys: list[str] = Field(default_factory=lambda: ["status"])

    def match(self, method: str, path: str) -> dict[str, str] | None:
        """Match HTTP method and path, returning extracted path parameters if matched."""
        if method.upper() != self.method.upper():
            return None
        regex = "^" + re.sub(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", r"(?P<\1>[^/]+)", self.path_pattern)
        regex += "$"
        matched = re.match(regex, path)
        return matched.groupdict() if matched is not None else None


def match_http_route(
    routes: Sequence[HttpRouteRule],
    method: str,
    path: str,
) -> tuple[HttpRouteRule | None, dict[str, str]]:
    """Find the first matching HttpRouteRule and extracted path parameters."""
    for rule in routes:
        if (params := rule.match(method, path)) is not None:
            return rule, params
    return None, {}


DEFAULT_DEMO_HTTP_ROUTES: tuple[HttpRouteRule, ...] = (
    HttpRouteRule(
        method="PATCH",
        path_pattern="/orders/{order_id}",
        tool_name="update_order_status",
        snapshot_path="/orders/{order_id}",
        compensate_method="PATCH",
        compensate_path="/orders/{order_id}",
        compensate_body_keys=["status"],
    ),
    HttpRouteRule(
        method="POST",
        path_pattern="/orders/{order_id}/refund",
        tool_name="issue_refund",
        snapshot_path="/orders/{order_id}",
    ),
    HttpRouteRule(
        method="DELETE",
        path_pattern="/orders",
        tool_name="delete_orders",
        snapshot_path="/orders",
    ),
)


class HttpUpstreamSnapshotProvider:
    """Captures pre/post REST state using integer version, HTTP ETag, or SHA-256 fallback."""

    def __init__(
        self,
        upstream_client: httpx.AsyncClient,
        routes: Sequence[HttpRouteRule],
    ) -> None:
        self._client = upstream_client
        self._by_tool: dict[str, HttpRouteRule] = {r.tool_name: r for r in routes}

    async def capture(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        phase: Literal["before", "after"] = "before",
    ) -> SnapshotData:
        """Fetch live REST resource via GET and extract OCC version / ETag / SHA-256 hash."""
        rule = self._by_tool.get(tool_name)
        if rule is None:
            raise SnapshotCaptureError(f"No HTTP snapshot route configured for '{tool_name}'.")

        try:
            snap_path = rule.snapshot_path.format(**arguments)
        except KeyError as exc:
            raise SnapshotCaptureError(
                f"Missing path argument {exc} for HTTP snapshot '{rule.snapshot_path}'."
            ) from exc

        try:
            resp = await self._client.get(snap_path, timeout=10.0, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise SnapshotCaptureError(
                f"Upstream snapshot GET '{snap_path}' failed: {exc}"
            ) from exc

        if resp.is_redirect and "location" in resp.headers:
            validate_outbound_url(resp.headers["location"], allow_private=False)

        if resp.status_code == 404 and phase == "after" and rule.method.upper() == "DELETE":
            return SnapshotData(
                target_resource=snap_path,
                state={"deleted": True},
                version=None,
                affected_rows=0,
            )

        if resp.status_code >= 400:
            raise SnapshotCaptureError(
                f"Upstream snapshot GET '{snap_path}' returned HTTP {resp.status_code}."
            )

        try:
            raw_json: Any = resp.json()
        except ValueError as exc:
            raise SnapshotCaptureError(
                f"Upstream snapshot GET '{snap_path}' returned invalid JSON."
            ) from exc

        state_dict: dict[str, Any]
        affected_rows = 1
        if isinstance(raw_json, dict):
            state_dict = raw_json
            if isinstance(arguments.get("order_ids"), list):
                affected_rows = len(arguments["order_ids"])
        elif isinstance(raw_json, list):
            if isinstance(arguments.get("order_ids"), list):
                target_ids = {str(x) for x in arguments["order_ids"]}
                matched = [item for item in raw_json if str(item.get("order_id")) in target_ids]
                state_dict = {"orders": matched}
                affected_rows = len(matched)
            else:
                state_dict = {"items": raw_json}
                affected_rows = len(raw_json)
        else:
            state_dict = {"value": raw_json}

        version = (
            int(state_dict["version"])
            if isinstance(state_dict.get("version"), int)
            else None
        )
        etag = resp.headers.get("ETag") or resp.headers.get("etag")
        state_hash = (
            hashlib.sha256(etag.encode("utf-8")).hexdigest()
            if etag is not None
            else compute_state_hash(state_dict)
        )
        return SnapshotData(
            target_resource=snap_path,
            state=state_dict,
            version=version,
            state_hash=state_hash,
            affected_rows=affected_rows,
        )


def build_http_compensators(
    routes: Sequence[HttpRouteRule],
    upstream_client: httpx.AsyncClient,
) -> dict[str, CompensatorHandler]:
    """Create HTTP compensator callbacks for routes defining compensate_method/path."""
    handlers: dict[str, CompensatorHandler] = {}

    for rule in routes:
        if not rule.compensate_method or not rule.compensate_path:
            continue

        def _make_handler(r: HttpRouteRule) -> CompensatorHandler:
            async def _compensate(args: dict[str, Any], before_state: dict[str, Any]) -> None:
                merged = {**before_state, **args}
                assert r.compensate_path is not None and r.compensate_method is not None
                target = r.compensate_path.format(**merged)
                body = {k: before_state[k] for k in r.compensate_body_keys if k in before_state}
                resp = await upstream_client.request(
                    r.compensate_method,
                    target,
                    json=body,
                    timeout=15.0,
                    follow_redirects=False,
                )
                if resp.status_code in (409, 412):
                    raise OCCConflictError(
                        f"Upstream OCC precondition failed (HTTP {resp.status_code}) on {target}."
                    )
                resp.raise_for_status()

            return _compensate

        handlers[rule.tool_name] = _make_handler(rule)

    return handlers
