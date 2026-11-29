"""Durable reverse-DAG compensating rollback engine with OCC and crash recovery."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

from revertx.core.dag import reverse_execution_order
from revertx.core.exceptions import OCCConflictError, RollbackError
from revertx.core.ledger import LedgerStore
from revertx.core.models import (
    ActionLogRecord,
    RecoveryContract,
    RunStatus,
    SnapshotData,
    SnapshotProvider,
    StepStatus,
)
from revertx.core.policy import PolicyConfig
from revertx.core.security import redact_payload, redact_text

logger = logging.getLogger("revertx.rollback")

CompensatorHandler = Callable[[dict[str, Any], dict[str, Any]], Awaitable[Any]]

_VOLATILE_OCC_KEYS = frozenset({"version", "updated_at"})
_ELIGIBLE_STEP_STATUSES = frozenset(
    {
        StepStatus.EXECUTED,
        StepStatus.COMPENSATION_PENDING,
        StepStatus.COMPENSATING,
    }
)


class RollbackReport(BaseModel):
    """Structured summary of a reverse-DAG compensating rollback execution."""

    run_id: str
    final_run_status: RunStatus
    compensated_steps: list[str] = Field(default_factory=list)
    skipped_idempotent_steps: list[str] = Field(default_factory=list)
    conflict_steps: list[str] = Field(default_factory=list)
    manual_followup_steps: list[str] = Field(default_factory=list)
    failed_steps: list[str] = Field(default_factory=list)


class RollbackEngine:
    """Executes idempotent reverse-DAG compensation with OCC conflict detection."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        snapshot_provider: SnapshotProvider | None = None,
        compensators: Mapping[str, CompensatorHandler] | None = None,
        policy: PolicyConfig | None = None,
        alert_hook: Callable[[str], Awaitable[None]] | None = None,
    ) -> None:
        self._ledger = ledger
        self._snapshot_provider = snapshot_provider
        self._compensators: dict[str, CompensatorHandler] = dict(compensators or {})
        self._policy = policy
        self._alert_hook = alert_hook

    def register_compensator(self, name: str, handler: CompensatorHandler) -> None:
        """Publicly register or update a compensator callback for runtime adapters."""
        self._compensators[name] = handler

    async def rollback_run(
        self,
        run_id: str,
        *,
        raise_on_failure: bool = True,
        from_recovery_sweep: bool = False,
    ) -> RollbackReport:
        """Compensate executed steps for run_id in reverse topological order."""
        if not from_recovery_sweep:
            acquired = await self._ledger.acquire_rollback_lock(run_id)
            if not acquired:
                current = await self._ledger.get_run(run_id)
                return RollbackReport(
                    run_id=run_id,
                    final_run_status=current.status if current is not None else RunStatus.FAILED,
                )

        actions = await self._ledger.get_run_actions(run_id)
        reverse_steps = reverse_execution_order(actions)
        eligible = [s for s in reverse_steps if s.status in _ELIGIBLE_STEP_STATUSES]

        if not eligible:
            await self._ledger.update_run_status(run_id, RunStatus.ROLLED_BACK)
            return RollbackReport(run_id=run_id, final_run_status=RunStatus.ROLLED_BACK)

        await self._ledger.update_run_status(run_id, RunStatus.COMPENSATING)
        for step in eligible:
            if step.status == StepStatus.EXECUTED:
                await self._ledger.transition_step_status(
                    step.step_id, StepStatus.COMPENSATION_PENDING
                )

        report = RollbackReport(run_id=run_id, final_run_status=RunStatus.COMPENSATING)
        first_error: RollbackError | None = None

        for step in eligible:
            err = await self._rollback_single_step(step, report)
            if err is not None:
                first_error = err
                # Poison-pill / OCC guard: halt earlier dependent steps cleanly and alert
                if self._alert_hook is not None:
                    try:
                        await self._alert_hook(
                            redact_text(
                                f"[RevertX RECONCILIATION REQUIRED] run={run_id} halted at "
                                f"step={step.step_id}: {err}"
                            )
                        )
                    except Exception as alert_exc:
                        logger.error("Reconciliation alert failed: %s", alert_exc)
                break

        has_issues = bool(
            report.conflict_steps or report.failed_steps or report.manual_followup_steps
        )
        final_status = RunStatus.FAILED if has_issues else RunStatus.ROLLED_BACK
        await self._ledger.update_run_status(run_id, final_status)
        report.final_run_status = final_status

        if raise_on_failure and first_error is not None:
            raise first_error
        return report

    async def recover_stranded_compensations(self) -> list[RollbackReport]:
        """Startup sweep resuming or flagging runs stranded in COMPENSATING after a crash."""
        stranded = await self._ledger.get_stranded_runs()
        reports: list[RollbackReport] = []
        for run in stranded:
            logger.warning("Startup recovery sweep resuming stranded run_id=%s", run.run_id)
            try:
                report = await self.rollback_run(
                    run.run_id,
                    raise_on_failure=False,
                    from_recovery_sweep=True,
                )
                reports.append(report)
            except Exception as exc:
                logger.error("Recovery sweep failed for run_id=%s error=%s", run.run_id, exc)
                await self._ledger.update_run_status(run.run_id, RunStatus.FAILED)
        return reports

    async def _rollback_single_step(
        self,
        step: ActionLogRecord,
        report: RollbackReport,
    ) -> RollbackError | None:
        if step.recovery_contract == RecoveryContract.READ_ONLY:
            return None

        idempotency_key = f"{step.run_id}:{step.step_id}:rollback"
        existing_rb = await self._ledger.get_rollback_by_idempotency_key(idempotency_key)
        if existing_rb is not None and existing_rb.outcome == "COMPENSATED":
            report.skipped_idempotent_steps.append(step.step_id)
            return None

        if step.recovery_contract in (RecoveryContract.IRREVERSIBLE, RecoveryContract.UNSUPPORTED):
            detail = (
                f"Step '{step.tool_name}' has recovery_contract="
                f"'{step.recovery_contract.value}' and requires manual follow-up."
            )
            await self._ledger.transition_step_status(step.step_id, StepStatus.COMPENSATION_FAILED)
            await self._ledger.record_rollback_log(
                run_id=step.run_id,
                step_id=step.step_id,
                idempotency_key=idempotency_key,
                outcome="MANUAL_FOLLOW_UP_REQUIRED",
                error_detail=detail,
            )
            report.manual_followup_steps.append(step.step_id)
            return None

        await self._ledger.transition_step_status(step.step_id, StepStatus.COMPENSATING)
        args = _safe_json_dict(step.args_json)
        before_state = _safe_json_dict(step.before_state_json)
        is_create = step.operation_type == "create"
        if before_state is None:
            if not is_create:
                return await self._fail_step(
                    step, idempotency_key, report, "Missing before_state_json snapshot."
                )
            before_state = {}

        tool_output = _safe_json_dict(step.output_json)
        after_state = _safe_json_dict(step.after_state_json)
        created_id_field = self._get_created_id_field(step.tool_name)
        created_id: Any = None
        if is_create and created_id_field is not None:
            created_id = _extract_dot_path(tool_output, created_id_field)
            if created_id is None:
                created_id = _extract_dot_path(after_state, created_id_field)
            if created_id is None or (isinstance(created_id, str) and not created_id.strip()):
                return await self._fail_step(
                    step,
                    idempotency_key,
                    report,
                    f"Missing required created_id_field '{created_id_field}' for CREATE rollback.",
                )

        snap_args = dict(args or {})
        if created_id is not None:
            snap_args["__created_id__"] = created_id
            if created_id_field and "." not in created_id_field:
                snap_args.setdefault(created_id_field, created_id)

        live_snap = await self._read_live_snapshot(step, snap_args)
        if is_create:
            if step.status == StepStatus.COMPENSATING and (
                live_snap is None or live_snap.state is None
            ):
                await self._mark_compensated(step, idempotency_key, report)
                return None
            if live_snap is not None and live_snap.state is not None:
                conflict_reason = _detect_occ_conflict(step, live_snap)
                if conflict_reason is not None:
                    await self._ledger.transition_step_status(
                        step.step_id, StepStatus.ROLLBACK_CONFLICT
                    )
                    await self._ledger.record_rollback_log(
                        run_id=step.run_id,
                        step_id=step.step_id,
                        idempotency_key=idempotency_key,
                        outcome="ROLLBACK_CONFLICT",
                        error_detail=conflict_reason,
                    )
                    report.conflict_steps.append(step.step_id)
                    return RollbackError(
                        conflict_reason, run_id=step.run_id, step_id=step.step_id
                    )
        else:
            if live_snap is None:
                return await self._fail_step(
                    step, idempotency_key, report, "Unable to read live record for OCC check."
                )

            # Crash recovery: if crashed mid-COMPENSATING after state already restored
            if step.status == StepStatus.COMPENSATING and _business_state_matches(
                live_snap.state, before_state
            ):
                await self._mark_compensated(step, idempotency_key, report)
                return None

            conflict_reason = _detect_occ_conflict(step, live_snap)
            if conflict_reason is not None:
                await self._ledger.transition_step_status(
                    step.step_id, StepStatus.ROLLBACK_CONFLICT
                )
                await self._ledger.record_rollback_log(
                    run_id=step.run_id,
                    step_id=step.step_id,
                    idempotency_key=idempotency_key,
                    outcome="ROLLBACK_CONFLICT",
                    error_detail=conflict_reason,
                )
                report.conflict_steps.append(step.step_id)
                return RollbackError(conflict_reason, run_id=step.run_id, step_id=step.step_id)

        handler_name = step.compensator_name or step.tool_name
        handler = self._compensators.get(handler_name)
        if handler is None:
            return await self._fail_step(
                step, idempotency_key, report, f"No compensator registered for '{handler_name}'."
            )

        exec_args = dict(args or {})
        exec_args["__operation_type__"] = step.operation_type
        if tool_output is not None:
            exec_args["__tool_output__"] = tool_output
        if after_state is not None:
            exec_args["__after_state__"] = after_state
        if created_id is not None:
            exec_args["__created_id__"] = created_id
        if step.version_after is not None:
            exec_args["__expected_version__"] = step.version_after
        if step.state_hash_after is not None:
            exec_args["__expected_state_hash__"] = step.state_hash_after

        try:
            await handler(exec_args, before_state)
        except OCCConflictError as exc:
            await self._ledger.transition_step_status(step.step_id, StepStatus.ROLLBACK_CONFLICT)
            await self._ledger.record_rollback_log(
                run_id=step.run_id,
                step_id=step.step_id,
                idempotency_key=idempotency_key,
                outcome="ROLLBACK_CONFLICT",
                error_detail=str(exc),
            )
            report.conflict_steps.append(step.step_id)
            return OCCConflictError(str(exc), run_id=step.run_id, step_id=step.step_id)
        except Exception as exc:
            return await self._fail_step(
                step, idempotency_key, report, f"Compensator '{handler_name}' failed: {exc}"
            )

        if self._requires_verification(step.tool_name):
            verified_snap = await self._read_live_snapshot(step, snap_args)
            if is_create:
                if self._snapshot_provider is None or (
                    verified_snap is not None and verified_snap.state is not None
                ):
                    return await self._fail_step(
                        step,
                        idempotency_key,
                        report,
                        "Post-compensation verification failed: created resource still exists.",
                    )
            elif verified_snap is None or not _business_state_matches(
                verified_snap.state, before_state
            ):
                return await self._fail_step(
                    step,
                    idempotency_key,
                    report,
                    "Post-compensation verification failed: "
                    "live state does not match before_state.",
                )

        await self._mark_compensated(step, idempotency_key, report)
        return None

    async def _read_live_snapshot(
        self,
        step: ActionLogRecord,
        args: dict[str, Any] | None,
    ) -> SnapshotData | None:
        if self._snapshot_provider is None:
            return None
        try:
            return await self._snapshot_provider.capture(step.tool_name, args or {}, phase="before")
        except Exception as exc:
            logger.error(
                "Live OCC snapshot read failed run_id=%s step_id=%s error=%s",
                step.run_id,
                step.step_id,
                exc,
            )
            return None

    async def _mark_compensated(
        self,
        step: ActionLogRecord,
        idempotency_key: str,
        report: RollbackReport,
    ) -> None:
        await self._ledger.transition_step_status(step.step_id, StepStatus.COMPENSATED)
        await self._ledger.record_rollback_log(
            run_id=step.run_id,
            step_id=step.step_id,
            idempotency_key=idempotency_key,
            outcome="COMPENSATED",
        )
        report.compensated_steps.append(step.step_id)

    async def _fail_step(
        self,
        step: ActionLogRecord,
        idempotency_key: str,
        report: RollbackReport,
        reason: str,
    ) -> RollbackError:
        logger.error(
            "Rollback failed run_id=%s step_id=%s reason=%s",
            step.run_id,
            step.step_id,
            reason,
        )
        await self._ledger.transition_step_status(step.step_id, StepStatus.COMPENSATION_FAILED)
        await self._ledger.record_rollback_log(
            run_id=step.run_id,
            step_id=step.step_id,
            idempotency_key=idempotency_key,
            outcome="COMPENSATION_FAILED",
            error_detail=reason,
        )
        report.failed_steps.append(step.step_id)
        return RollbackError(reason, run_id=step.run_id, step_id=step.step_id)

    def _requires_verification(self, tool_name: str) -> bool:
        if self._policy is None:
            return True
        tool_policy = self._policy.tools.get(tool_name)
        return tool_policy.verification.required if tool_policy is not None else True

    def _get_created_id_field(self, tool_name: str) -> str | None:
        if self._policy is None:
            return None
        tool_policy = self._policy.tools.get(tool_name)
        return tool_policy.created_id_field if tool_policy is not None else None


def _extract_dot_path(payload: dict[str, Any] | None, field_path: str) -> Any:
    if payload is None:
        return None
    current: Any = payload
    for part in field_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _detect_occ_conflict(step: ActionLogRecord, live: SnapshotData) -> str | None:
    if step.version_after is not None and live.version is not None:
        if live.version != step.version_after:
            return (
                f"OCC version conflict on '{step.tool_name}': "
                f"expected version_after={step.version_after}, found live version={live.version}."
            )
        return None

    live_hash = live.resolved_hash()
    if step.state_hash_after is not None and live_hash != step.state_hash_after:
        return (
            f"OCC state-hash conflict on '{step.tool_name}': "
            "live record was modified externally after execution."
        )
    return None


def _business_state_matches(
    live_state: dict[str, Any] | None,
    before_state: dict[str, Any],
) -> bool:
    if live_state is None:
        return False
    safe_live = redact_payload(live_state, include_pii=False)
    safe_before = redact_payload(before_state, include_pii=False)
    return {k: v for k, v in safe_live.items() if k not in _VOLATILE_OCC_KEYS} == {
        k: v for k, v in safe_before.items() if k not in _VOLATILE_OCC_KEYS
    }


def _safe_json_dict(raw: str | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None
