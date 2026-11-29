"""Durable ledger-backed sliding-window blast-radius circuit breaker."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from revertx.core.exceptions import PolicyViolationError
from revertx.core.ledger import LedgerStore
from revertx.core.models import SnapshotData
from revertx.core.policy import BlastRadiusRule
from revertx.core.security import redact_text

logger = logging.getLogger("revertx.circuit_breaker")

BreakerAlertHook = Callable[[str], Awaitable[None]]


class SlidingWindowCircuitBreaker:
    """Enforces durable sliding-window call, row, and monetary blast-radius limits."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        alert_hook: BreakerAlertHook | None = None,
    ) -> None:
        self._ledger = ledger
        self._alert_hook = alert_hook

    async def check(
        self,
        *,
        run_id: str,
        step_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        before_snapshot: SnapshotData,
        rule: BlastRadiusRule,
        requires_approval: bool = False,
        shadow_mode: bool = False,
        session: AsyncSession | None = None,
        notify_on_trip: bool = True,
    ) -> None:
        """Verify incoming mutation does not breach sliding-window blast-radius limits."""
        recent = await self._ledger.get_recent_mutating_actions(
            run_id,
            window_seconds=rule.window_seconds,
            shadow_mode=shadow_mode,
            session=session,
        )
        recent_writes = len(recent)
        recent_rows = sum(step.affected_rows for step in recent)
        incoming_rows = before_snapshot.affected_rows

        if recent_writes + 1 > rule.max_writes_per_window:
            await self._trip(
                run_id=run_id,
                step_id=step_id,
                tool_name=tool_name,
                reason=(
                    f"Blast-radius circuit breaker tripped: {recent_writes + 1} writes in "
                    f"{rule.window_seconds}s exceeds max_writes_per_window "
                    f"({rule.max_writes_per_window})."
                ),
                notify_on_trip=notify_on_trip,
            )

        if recent_rows + incoming_rows > rule.max_rows_per_window:
            await self._trip(
                run_id=run_id,
                step_id=step_id,
                tool_name=tool_name,
                reason=(
                    f"Blast-radius circuit breaker tripped: {recent_rows + incoming_rows} rows "
                    f"in {rule.window_seconds}s exceeds max_rows_per_window "
                    f"({rule.max_rows_per_window})."
                ),
                notify_on_trip=notify_on_trip,
            )

        if (
            not requires_approval
            and rule.max_amount_per_window is not None
            and "amount" in arguments
        ):
            incoming_amount = _safe_amount(arguments.get("amount"))
            recent_amount = sum(_extract_step_amount(step.args_json) for step in recent)
            if recent_amount + incoming_amount > rule.max_amount_per_window:
                await self._trip(
                    run_id=run_id,
                    step_id=step_id,
                    tool_name=tool_name,
                    reason=(
                        f"Blast-radius circuit breaker tripped: cumulative amount "
                        f"{recent_amount + incoming_amount:.2f} in {rule.window_seconds}s "
                        f"exceeds max_amount_per_window ({rule.max_amount_per_window:.2f})."
                    ),
                    notify_on_trip=notify_on_trip,
                )

        if (
            not requires_approval
            and rule.max_amount_per_run is not None
            and "amount" in arguments
        ):
            incoming_amount = _safe_amount(arguments.get("amount"))
            all_run_actions = await self._ledger.get_run_mutating_actions(
                run_id, shadow_mode=shadow_mode, session=session
            )
            cumulative_run_amount = sum(
                _extract_step_amount(step.args_json) for step in all_run_actions
            )
            if cumulative_run_amount + incoming_amount > rule.max_amount_per_run:
                await self._trip(
                    run_id=run_id,
                    step_id=step_id,
                    tool_name=tool_name,
                    reason=(
                        f"Cumulative salami-slicing budget exceeded: "
                        f"{cumulative_run_amount + incoming_amount:.2f} in run '{run_id}' "
                        f"exceeds max_amount_per_run ({rule.max_amount_per_run:.2f})."
                    ),
                    notify_on_trip=notify_on_trip,
                )

    async def notify_trip(self, *, run_id: str, step_id: str, reason: str) -> None:
        """Dispatch external alert hook safely after releasing any ledger transaction."""
        if self._alert_hook is None:
            return
        safe_reason = redact_text(reason)
        try:
            await self._alert_hook(f"[RevertX ALERT] run={run_id} step={step_id}: {safe_reason}")
        except Exception as exc:
            logger.error(
                "Breaker alert hook failed run_id=%s step_id=%s error=%s",
                run_id,
                step_id,
                exc,
            )

    async def _trip(
        self,
        *,
        run_id: str,
        step_id: str,
        tool_name: str,
        reason: str,
        notify_on_trip: bool = True,
    ) -> None:
        safe_reason = redact_text(reason)
        logger.warning(
            "Circuit breaker tripped run_id=%s step_id=%s tool=%s reason=%s",
            run_id,
            step_id,
            tool_name,
            safe_reason,
        )
        if notify_on_trip:
            await self.notify_trip(run_id=run_id, step_id=step_id, reason=safe_reason)
        raise PolicyViolationError(safe_reason, run_id=run_id, step_id=step_id)


def _safe_amount(raw: Any) -> float:
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return 0.0


def _extract_step_amount(args_json: str) -> float:
    try:
        parsed = json.loads(args_json)
    except ValueError:
        return 0.0
    if isinstance(parsed, dict) and "amount" in parsed:
        return _safe_amount(parsed.get("amount"))
    return 0.0
