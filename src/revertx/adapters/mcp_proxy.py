"""Thin FastMCP proxy adapter routing intercepted tool calls through RevertXEngine."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.providers.proxy import FastMCPProxy

from revertx.adapters.mcp_http import (
    StreamableHTTPOriginMiddleware,
    create_mcp_http_app,
    run_mcp_proxy_http,
)
from revertx.adapters.mcp_interceptor import (
    InterceptedToolCall,
    PassThroughInterceptorMiddleware,
)
from revertx.adapters.mcp_interceptor import (
    _mcp_run_var as _mcp_run_var,  # re-exported for tests/tools
)
from revertx.core.engine import RevertXEngine
from revertx.core.mcp_guard import ToolSchemaGuard

__all__ = [
    "InterceptedToolCall",
    "PassThroughInterceptorMiddleware",
    "StreamableHTTPOriginMiddleware",
    "create_mcp_http_app",
    "create_mcp_proxy",
    "run_mcp_proxy_http",
]


def create_mcp_proxy(
    target: FastMCP[Any] | str,
    *,
    name: str = "revertx-proxy",
    run_id: str | None = None,
    events: list[InterceptedToolCall] | None = None,
    printer: Callable[[str], None] | None = None,
    engine: RevertXEngine | None = None,
    schema_guard: ToolSchemaGuard | None = None,
    json_output: bool = False,
) -> FastMCPProxy:
    """Create a FastMCP proxy wrapping target and enforcing RevertXEngine + schema guard."""
    proxy = create_proxy(target, name=name)
    upstream = target if isinstance(target, FastMCP) else None
    interceptor = PassThroughInterceptorMiddleware(
        run_id=run_id,
        events=events,
        printer=printer,
        engine=engine,
        schema_guard=schema_guard,
        upstream_server=upstream,
        json_output=json_output,
    )
    proxy.add_middleware(interceptor)
    return proxy
