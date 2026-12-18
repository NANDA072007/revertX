"""Pass-through FastMCP middleware intercepting tool calls via RevertXEngine."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from typing import Any, cast
from uuid import uuid4

import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import Tool, ToolResult
from pydantic import BaseModel, Field

from revertx.adapters.shadow_json import json_record
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import ApprovalPendingError, RevertXError
from revertx.core.mcp_guard import ToolSchemaGuard
from revertx.core.models import StepStatus
from revertx.core.security import redact_payload

logger = logging.getLogger("revertx.mcp_proxy")

_mcp_run_var: ContextVar[str | None] = ContextVar("revertx_mcp_run_id", default=None)
_mcp_step_var: ContextVar[tuple[str, str] | None] = ContextVar(
    "revertx_mcp_last_step_by_run", default=None
)


class InterceptedToolCall(BaseModel):
    """Structured record of a single intercepted MCP tool call."""

    run_id: str
    step_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    outcome: str
    error_detail: str | None = None


class _UpstreamToolError(Exception):
    def __init__(self, result: ToolResult, detail: str) -> None:
        self.result = result
        super().__init__(detail)


class PassThroughInterceptorMiddleware(Middleware):
    """Intercepts MCP tools, pins schemas, recovers crashes, and routes via RevertXEngine."""

    def __init__(
        self,
        *,
        run_id: str | None = None,
        events: list[InterceptedToolCall] | None = None,
        printer: Callable[[str], None] | None = None,
        engine: RevertXEngine | None = None,
        schema_guard: ToolSchemaGuard | None = None,
        upstream_server: FastMCP[Any] | None = None,
        json_output: bool = False,
    ) -> None:
        self.run_id = run_id or str(uuid4())
        self.events = events if events is not None else []
        self._printer = printer
        self._json_output = json_output
        self._engine = engine
        self._schema_guard = schema_guard
        self._upstream_server = upstream_server
        self._last_step_by_run: dict[str, str] = {}
        self._recovery_lock = asyncio.Lock()
        self._recovered = False

    async def ensure_recovered(self) -> None:
        """Run startup crash-recovery sweep once when wired to a RevertXEngine."""
        if self._recovered or self._engine is None:
            return
        async with self._recovery_lock:
            if not self._recovered:
                await self._engine.recover_stranded_compensations()
                self._recovered = True

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        """Pin initial tool schemas/descriptions and detect rug-pull mutations on listing."""
        await self.ensure_recovered()
        tools = await call_next(context)
        if self._schema_guard is not None:
            await self._schema_guard.verify_or_pin_tools(tools)
        return tools

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        """Verify schema fingerprint, enforce engine safety checks, and forward."""
        await self.ensure_recovered()
        step_id, tool_name = str(uuid4()), context.message.name
        arguments: dict[str, Any] = dict(context.message.arguments or {})
        active_run_id = _mcp_run_var.get() or self.run_id
        ctx_step = _mcp_step_var.get()
        parent_step_id = (
            ctx_step[1]
            if ctx_step is not None and ctx_step[0] == active_run_id
            else self._last_step_by_run.get(active_run_id)
        )
        if not self._json_output:
            self._emit(
                f"[RevertX] INTERCEPT run_id={active_run_id} step_id={step_id} tool={tool_name}"
            )

        async def _forward(_name: str, _args: dict[str, Any]) -> ToolResult:
            res = await call_next(context)
            if getattr(res, "is_error", False):
                parts = [getattr(b, "text", str(b)) for b in res.content]
                raise _UpstreamToolError(res, "; ".join(parts) or "Upstream tool error.")
            return res

        try:
            if self._schema_guard is not None and self._upstream_server is not None:
                upstream_tool = await self._upstream_server.get_tool(tool_name)
                if upstream_tool is not None:
                    await self._schema_guard.verify_single_tool(upstream_tool)
            if self._engine is not None:
                step, result = await self._engine.execute_tool(
                    run_id=active_run_id,
                    step_id=step_id,
                    parent_step_id=parent_step_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    executor=_forward,
                )
                self._last_step_by_run[active_run_id] = step.step_id
                _mcp_step_var.set((active_run_id, step.step_id))
                if step.status in (
                    StepStatus.WOULD_EXECUTE,
                    StepStatus.WOULD_REQUIRE_APPROVAL,
                    StepStatus.WOULD_BLOCK,
                ):
                    self._record(active_run_id, step_id, tool_name, arguments, step.status.value)
                    if self._json_output:
                        # Plain str (not a tuple): fastmcp json.dumps tuple content,
                        # which would double-encode this object into ["{...}"].
                        return ToolResult(
                            content=json_record(
                                decision=step.status.value,
                                tool_name=tool_name,
                                arguments=cast(
                                    dict[str, Any], redact_payload(arguments, include_pii=True)
                                ),
                                run_id=active_run_id,
                                step_id=step.step_id,
                                preview=step.output_json or "{}",
                            ),
                            is_error=True,
                        )
                    return ToolResult(
                        content=(
                            f"[RevertX SHADOW_PREVIEW] status={step.status.value} "
                            f"run_id={active_run_id} step_id={step.step_id}: "
                            f"{step.output_json or '{}'}"
                        ),
                        is_error=True,
                    )
            else:
                result = await _forward(tool_name, arguments)
        except _UpstreamToolError as exc:
            self._record(active_run_id, step_id, tool_name, arguments, "ERROR", str(exc))
            return exc.result
        except ApprovalPendingError as exc:
            self._record(
                active_run_id, step_id, tool_name, arguments, "PENDING_APPROVAL", str(exc)
            )
            return ToolResult(
                content=(
                    f"[RevertX PENDING_APPROVAL] approval_id={exc.approval_id} "
                    f"run_id={exc.run_id} step_id={exc.step_id}: {exc}"
                ),
                is_error=True,
            )
        except RevertXError as exc:
            self._record(active_run_id, step_id, tool_name, arguments, "BLOCKED", str(exc))
            return ToolResult(content=f"[RevertX BLOCKED] {exc}", is_error=True)
        except Exception as exc:
            self._record(active_run_id, step_id, tool_name, arguments, "ERROR", str(exc))
            raise

        self._record(active_run_id, step_id, tool_name, arguments, "SUCCESS")
        return cast(ToolResult, result)

    def _record(
        self,
        run_id: str,
        step_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        outcome: str,
        error_detail: str | None = None,
    ) -> None:
        safe_args = cast(dict[str, Any], redact_payload(arguments, include_pii=True))
        if self._json_output:
            # JSON Lines mode: exactly one object per intercepted action on the
            # printer/logger stream (human-readable lines are suppressed).
            message = json_record(
                decision=outcome,
                tool_name=tool_name,
                arguments=safe_args,
                run_id=run_id,
                step_id=step_id,
                error_detail=error_detail,
            )
            if outcome in ("ERROR", "BLOCKED"):
                logger.error(message)
            else:
                logger.info(message)
            if self._printer is not None:
                self._printer(message)
        else:
            if outcome in ("ERROR", "BLOCKED"):
                logger.error(
                    "MCP %s run_id=%s step_id=%s tool=%s detail=%s",
                    outcome,
                    run_id,
                    step_id,
                    tool_name,
                    error_detail,
                )
            self._emit(f"[RevertX] {outcome} run_id={run_id} step_id={step_id} tool={tool_name}")
        self.events.append(
            InterceptedToolCall(
                run_id=run_id,
                step_id=step_id,
                tool_name=tool_name,
                arguments=safe_args,
                outcome=outcome,
                error_detail=error_detail,
            )
        )

    def _emit(self, message: str) -> None:
        logger.info(message)
        if self._printer is not None:
            self._printer(message)
