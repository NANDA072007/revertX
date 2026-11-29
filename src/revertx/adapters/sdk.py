"""Thin Python SDK adapter exposing RevertXClient and @protect."""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any, Literal, ParamSpec, TypeVar, cast
from uuid import uuid4

from revertx.core.approvals import ApprovalGate
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import RevertXConfigurationError, RevertXError
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, SnapshotData
from revertx.core.policy import PolicyConfig
from revertx.core.rollback import CompensatorHandler, RollbackReport

logger = logging.getLogger("revertx.sdk")

P = ParamSpec("P")
R = TypeVar("R")
SnapshotFn = Callable[[dict[str, Any], Literal["before", "after"]], Awaitable[SnapshotData]]

_active_run_var: ContextVar[str | None] = ContextVar("revertx_active_run_id", default=None)
_last_step_var: ContextVar[str | None] = ContextVar("revertx_last_step_id", default=None)


class _SdkSnapshotRouter:
    def __init__(self) -> None:
        self._readers: dict[str, SnapshotFn] = {}

    def register(self, tool_name: str, fn: SnapshotFn) -> None:
        self._readers[tool_name] = fn

    async def capture(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        phase: Literal["before", "after"] = "before",
    ) -> SnapshotData:
        reader = self._readers.get(tool_name)
        if reader is None:
            raise RevertXConfigurationError(
                f"No SDK snapshot_fn registered for tool '{tool_name}'."
            )
        return await reader(arguments, phase)


class RevertXClient:
    """Drop-in Python SDK wrapping RevertXEngine for custom agent scripts."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        policy: PolicyConfig | None = None,
        approval_gate: ApprovalGate | None = None,
    ) -> None:
        self._ledger = ledger
        self._snapshot_router = _SdkSnapshotRouter()
        self._ambient_run_id = str(uuid4())
        self._started = False
        self._startup_lock = asyncio.Lock()
        self._engine = RevertXEngine(
            ledger,
            snapshot_provider=self._snapshot_router,
            policy=policy,
            approval_gate=approval_gate,
            compensator_handlers={},
        )

    @property
    def default_run_id(self) -> str:
        """Default run_id used for chained @protect calls outside an explicit session()."""
        return self._ambient_run_id

    async def startup(self) -> list[RollbackReport]:
        """Initialize ledger schema and recover any stranded COMPENSATING runs."""
        async with self._startup_lock:
            if not self._started:
                await self._ledger.init_schema()
                self._started = True
        reports = await self._engine.recover_stranded_compensations()
        if reports:
            logger.warning("SDK startup recovery processed %d stranded run(s).", len(reports))
        return reports

    async def __aenter__(self) -> RevertXClient:
        await self.startup()
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def _ensure_started(self) -> None:
        if not self._started:
            await self.startup()

    @asynccontextmanager
    async def session(
        self, agent_name: str = "python-agent", *, run_id: str | None = None
    ) -> AsyncIterator[str]:
        """Bind a durable RevertX run_id to the current async execution context."""
        await self._ensure_started()
        resolved_run_id = run_id or str(uuid4())
        await self._ledger.ensure_run(resolved_run_id, agent_name=agent_name)
        run_tok = _active_run_var.set(resolved_run_id)
        step_tok = _last_step_var.set(None)
        logger.info("SDK session started run_id=%s agent=%s", resolved_run_id, agent_name)
        try:
            yield resolved_run_id
        finally:
            _last_step_var.reset(step_tok)
            _active_run_var.reset(run_tok)

    async def rollback(self, run_id: str) -> RollbackReport:
        """Manually trigger reverse-DAG rollback for run_id."""
        logger.info("SDK rollback requested run_id=%s", run_id)
        return await self._engine.rollback_run(run_id)

    def protect(
        self,
        *,
        tool_name: str | None = None,
        recovery_contract: RecoveryContract = RecoveryContract.COMPENSATABLE,
        operation_type: Literal["create", "update", "delete"] = "update",
        snapshot_fn: SnapshotFn | None = None,
        compensator_fn: CompensatorHandler | None = None,
    ) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
        """Decorator routing an async tool function through RevertXEngine."""

        def _decorator(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
            resolved_tool = tool_name or fn.__name__
            sig = inspect.signature(fn)
            if snapshot_fn is not None:
                self._snapshot_router.register(resolved_tool, snapshot_fn)
            self._engine.register_tool(
                resolved_tool,
                recovery_contract=recovery_contract,
                operation_type=operation_type,
                compensator=compensator_fn,
            )

            @functools.wraps(fn)
            async def _wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                await self._ensure_started()
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                run_id = _active_run_var.get() or self._ambient_run_id
                parent_step_id = _last_step_var.get()
                try:
                    step, result = await self._engine.execute_tool(
                        run_id=run_id,
                        tool_name=resolved_tool,
                        arguments=dict(bound.arguments),
                        executor=lambda _n, _a: fn(*args, **kwargs),
                        parent_step_id=parent_step_id,
                    )
                except RevertXError as exc:
                    logger.warning(
                        "SDK protected call blocked run_id=%s tool=%s error=%s",
                        run_id,
                        resolved_tool,
                        exc,
                    )
                    raise
                _last_step_var.set(step.step_id)
                logger.info(
                    "SDK protected call succeeded run_id=%s step_id=%s tool=%s",
                    run_id,
                    step.step_id,
                    resolved_tool,
                )
                return cast(R, result)

            return _wrapper

        return _decorator


def protect(
    client: RevertXClient,
    *,
    tool_name: str | None = None,
    recovery_contract: RecoveryContract = RecoveryContract.COMPENSATABLE,
    operation_type: Literal["create", "update", "delete"] = "update",
    snapshot_fn: SnapshotFn | None = None,
    compensator_fn: CompensatorHandler | None = None,
) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
    """Top-level @protect decorator bound to a RevertXClient instance."""
    return client.protect(
        tool_name=tool_name,
        recovery_contract=recovery_contract,
        operation_type=operation_type,
        snapshot_fn=snapshot_fn,
        compensator_fn=compensator_fn,
    )
