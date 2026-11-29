"""Core safety execution orchestrator tying policy, snapshots, breaker, and approvals."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Literal
from uuid import uuid4

import httpx

from revertx.core.approvals import ApprovalGate, compute_action_hash
from revertx.core.circuit_breaker import SlidingWindowCircuitBreaker
from revertx.core.exceptions import (
    AmbiguousExecutionError,
    ApprovalPendingError,
    ApprovalTimeoutError,
    PolicyViolationError,
    SnapshotCaptureError,
)
from revertx.core.ledger import LedgerStore
from revertx.core.models import (
    ActionLogRecord,
    RecoveryContract,
    RunStatus,
    SnapshotData,
    SnapshotProvider,
    StepStatus,
)
from revertx.core.policy import PolicyConfig, evaluate_policy
from revertx.core.rollback import CompensatorHandler, RollbackEngine, RollbackReport
from revertx.core.security import redact_text, validate_tool_arguments

logger = logging.getLogger("revertx.engine")

ToolExecutor = Callable[[str, dict[str, Any]], Awaitable[Any]]
ReconcilerFn = Callable[[str, dict[str, Any], str], Awaitable[SnapshotData | None]]


class RevertXEngine:
    """Deterministic execution safety orchestrator for AI agent tool calls."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        snapshot_provider: SnapshotProvider | None = None,
        tool_contracts: Mapping[str, RecoveryContract] | None = None,
        compensators: Mapping[str, str] | None = None,
        policy: PolicyConfig | None = None,
        approval_gate: ApprovalGate | None = None,
        circuit_breaker: SlidingWindowCircuitBreaker | None = None,
        rollback_engine: RollbackEngine | None = None,
        compensator_handlers: Mapping[str, CompensatorHandler] | None = None,
        reconciler: ReconcilerFn | None = None,
        auto_rollback_on_failure: bool = True,
        shadow_mode: bool = False,
    ) -> None:
        self._ledger = ledger
        self._snapshot_provider = snapshot_provider
        self._tool_contracts: dict[str, RecoveryContract] = dict(tool_contracts or {})
        self._tool_operation_types: dict[str, Literal["create", "update", "delete"]] = {}
        self._compensators: dict[str, str] = dict(compensators or {})
        self._policy = policy
        self._approval_gate = approval_gate
        self._reconciler = reconciler
        self._auto_rollback_on_failure = auto_rollback_on_failure
        self._shadow_mode = shadow_mode or (policy.shadow_mode if policy is not None else False)
        alert_hook = approval_gate.send_alert if approval_gate is not None else None
        self._circuit_breaker = circuit_breaker or (
            SlidingWindowCircuitBreaker(ledger, alert_hook=alert_hook)
            if policy is not None
            else None
        )
        self._rollback_engine = rollback_engine or (
            RollbackEngine(
                ledger,
                snapshot_provider=snapshot_provider,
                compensators=compensator_handlers,
                policy=policy,
                alert_hook=alert_hook,
            )
            if compensator_handlers is not None
            else None
        )

    async def rollback_run(
        self,
        run_id: str,
        *,
        raise_on_failure: bool = True,
    ) -> RollbackReport:
        """Delegate reverse-DAG compensating rollback for run_id."""
        alert_hook = self._approval_gate.send_alert if self._approval_gate is not None else None
        engine = self._rollback_engine or RollbackEngine(
            self._ledger,
            snapshot_provider=self._snapshot_provider,
            policy=self._policy,
            alert_hook=alert_hook,
        )
        return await engine.rollback_run(run_id, raise_on_failure=raise_on_failure)

    async def recover_stranded_compensations(self) -> list[RollbackReport]:
        """Run startup recovery sweep for runs stranded in COMPENSATING."""
        engine = self._rollback_engine or RollbackEngine(
            self._ledger,
            snapshot_provider=self._snapshot_provider,
            policy=self._policy,
            alert_hook=self._approval_gate.send_alert if self._approval_gate is not None else None,
        )
        return await engine.recover_stranded_compensations()

    def register_tool(
        self,
        tool_name: str,
        *,
        recovery_contract: RecoveryContract,
        operation_type: Literal["create", "update", "delete"] = "update",
        compensator: CompensatorHandler | None = None,
        compensator_name: str | None = None,
    ) -> None:
        """Publicly register a tool recovery contract and optional compensator callback."""
        self._tool_contracts[tool_name] = recovery_contract
        self._tool_operation_types[tool_name] = operation_type
        if compensator is not None:
            resolved_name = compensator_name or tool_name
            self._compensators[tool_name] = resolved_name
            self.register_compensator(resolved_name, compensator)

    def register_compensator(self, compensator_name: str, handler: CompensatorHandler) -> None:
        """Publicly register a compensator handler on the engine's RollbackEngine."""
        if self._rollback_engine is None:
            alert_hook = (
                self._approval_gate.send_alert if self._approval_gate is not None else None
            )
            self._rollback_engine = RollbackEngine(
                self._ledger,
                snapshot_provider=self._snapshot_provider,
                compensators={compensator_name: handler},
                policy=self._policy,
                alert_hook=alert_hook,
            )
            return
        self._rollback_engine.register_compensator(compensator_name, handler)

    async def execute_tool(
        self,
        *,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        executor: ToolExecutor,
        agent_name: str = "mcp-agent",
        parent_step_id: str | None = None,
        step_id: str | None = None,
    ) -> tuple[ActionLogRecord, Any]:
        """Run a tool call through Validation -> Policy -> Snapshot -> Breaker -> Gate -> Exec."""
        await self._ledger.ensure_run(run_id, agent_name=agent_name)
        resolved_step_id = step_id or str(uuid4())

        try:
            validate_tool_arguments(
                tool_name, arguments, run_id=run_id, step_id=resolved_step_id
            )
        except PolicyViolationError:
            await self._record_blocked_intent(
                run_id=run_id,
                step_id=resolved_step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=RecoveryContract.UNSUPPORTED,
                arguments=arguments,
            )
            raise

        ambiguous = await self._ledger.find_ambiguous_step(run_id, tool_name, arguments)
        if ambiguous is not None:
            raise PolicyViolationError(
                f"Retry blocked: prior step '{ambiguous.step_id}' for '{tool_name}' is "
                "in AMBIGUOUS_EXECUTION; reconcile downstream state before retrying.",
                run_id=run_id,
                step_id=ambiguous.step_id,
            )

        contract, compensator_name = self._resolve_contract(tool_name)
        if contract is None:
            await self._record_blocked_intent(
                run_id=run_id,
                step_id=resolved_step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=RecoveryContract.UNSUPPORTED,
                arguments=arguments,
            )
            raise PolicyViolationError(
                f"Tool '{tool_name}' is unclassified; failing closed.",
                run_id=run_id,
                step_id=resolved_step_id,
            )

        operation_type = self._resolve_operation_type(tool_name)
        idempotency_key = hashlib.sha256(
            f"{run_id}:{resolved_step_id}:{tool_name}".encode()
        ).hexdigest()
        is_mutating = contract != RecoveryContract.READ_ONLY
        before_snapshot: SnapshotData | None = None
        if is_mutating:
            before_snapshot = await self._capture_before_or_block(
                run_id=run_id,
                step_id=resolved_step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=contract,
                operation_type=operation_type,
                arguments=arguments,
            )

        if self._shadow_mode and is_mutating:
            return await self._execute_shadow_mutation(
                run_id=run_id,
                step_id=resolved_step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=contract,
                operation_type=operation_type,
                arguments=arguments,
                before_snapshot=before_snapshot,
                compensator_name=compensator_name,
                idempotency_key=idempotency_key,
            )

        requires_approval = False
        reasons: list[str] = []
        if self._policy is not None and is_mutating:
            assert before_snapshot is not None
            try:
                decision = evaluate_policy(
                    self._policy,
                    tool_name,
                    arguments,
                    before_snapshot,
                    run_id=run_id,
                    step_id=resolved_step_id,
                )
                requires_approval = decision.requires_approval
                reasons = decision.reasons
            except PolicyViolationError:
                async with self._ledger.locked_run_session(run_id) as session:
                    await self._ledger.record_action_intent(
                        run_id=run_id,
                        step_id=resolved_step_id,
                        parent_step_id=parent_step_id,
                        tool_name=tool_name,
                        recovery_contract=contract,
                        operation_type=operation_type,
                        arguments=arguments,
                        before_snapshot=before_snapshot,
                        compensator_name=compensator_name,
                        idempotency_key=idempotency_key,
                        status=StepStatus.BLOCKED,
                        session=session,
                    )
                    await session.commit()
                raise

        initial_status = StepStatus.PENDING_APPROVAL if requires_approval else StepStatus.PENDING
        tripped_exc: PolicyViolationError | None = None
        step: ActionLogRecord | None = None

        async with self._ledger.locked_run_session(run_id) as session:
            if (
                self._policy is not None
                and is_mutating
                and self._circuit_breaker is not None
                and before_snapshot is not None
            ):
                try:
                    await self._circuit_breaker.check(
                        run_id=run_id,
                        step_id=resolved_step_id,
                        tool_name=tool_name,
                        arguments=arguments,
                        before_snapshot=before_snapshot,
                        rule=self._policy.blast_radius,
                        requires_approval=requires_approval,
                        shadow_mode=False,
                        session=session,
                        notify_on_trip=False,
                    )
                except PolicyViolationError as exc:
                    await self._ledger.record_action_intent(
                        run_id=run_id,
                        step_id=resolved_step_id,
                        parent_step_id=parent_step_id,
                        tool_name=tool_name,
                        recovery_contract=contract,
                        operation_type=operation_type,
                        arguments=arguments,
                        before_snapshot=before_snapshot,
                        compensator_name=compensator_name,
                        idempotency_key=idempotency_key,
                        status=StepStatus.BLOCKED,
                        session=session,
                    )
                    await session.commit()
                    tripped_exc = exc

            if tripped_exc is None:
                if requires_approval:
                    target_resource = _resolve_target_resource(tool_name, before_snapshot)
                    expected_hash = compute_action_hash(tool_name, arguments, target_resource)
                    inflight = await self._ledger.find_inflight_approval(
                        run_id, expected_hash, session=session
                    )
                    if inflight is not None:
                        await session.rollback()
                        raise ApprovalPendingError(
                            f"Approval already pending ({inflight.approval_id}) for '{tool_name}'.",
                            approval_id=inflight.approval_id,
                            action_hash=inflight.action_hash,
                            run_id=run_id,
                            step_id=inflight.step_id,
                        )

                step = await self._ledger.record_action_intent(
                    run_id=run_id,
                    step_id=resolved_step_id,
                    parent_step_id=parent_step_id,
                    tool_name=tool_name,
                    recovery_contract=contract,
                    operation_type=operation_type,
                    arguments=arguments,
                    before_snapshot=before_snapshot,
                    compensator_name=compensator_name,
                    idempotency_key=idempotency_key,
                    status=initial_status,
                    session=session,
                )
                await session.commit()

        if tripped_exc is not None:
            if self._circuit_breaker is not None:
                await self._circuit_breaker.notify_trip(
                    run_id=run_id,
                    step_id=resolved_step_id,
                    reason=str(tripped_exc),
                )
            raise tripped_exc

        assert step is not None

        if requires_approval:
            await self._await_crypto_approval(
                run_id=run_id,
                step=step,
                tool_name=tool_name,
                arguments=arguments,
                before_snapshot=before_snapshot,
                reasons=reasons,
            )

        step = await self._ledger.transition_step_status(step.step_id, StepStatus.EXECUTING)

        try:
            result = await executor(tool_name, arguments)
        except (TimeoutError, httpx.TimeoutException, httpx.RemoteProtocolError) as exc:
            await self._handle_ambiguous_timeout(
                run_id=run_id,
                step=step,
                tool_name=tool_name,
                arguments=arguments,
                before_snapshot=before_snapshot,
                exc=exc,
            )
            raise
        except Exception as exc:
            logger.error(
                "Downstream tool failed run_id=%s step_id=%s tool=%s error=%s",
                run_id,
                step.step_id,
                tool_name,
                redact_text(str(exc)),
            )
            await self._ledger.transition_step_status(step.step_id, StepStatus.FAILED)
            await self._maybe_rollback_prior_steps(run_id)
            raise

        after_snapshot: SnapshotData | None = None
        final_status = StepStatus.EXECUTED
        if is_mutating:
            after_snapshot = await self._capture_after_or_fail(
                run_id=run_id,
                step_id=step.step_id,
                tool_name=tool_name,
                arguments=arguments,
            )
            if operation_type == "create":
                if after_snapshot.state is None and result is None:
                    final_status = StepStatus.ZERO_EFFECT
            elif _is_zero_effect_mutation(before_snapshot, after_snapshot):
                logger.warning(
                    "Zero-effect phantom mutation detected run_id=%s step_id=%s tool=%s",
                    run_id,
                    step.step_id,
                    tool_name,
                )
                final_status = StepStatus.ZERO_EFFECT

        step = await self._ledger.transition_step_status(
            step.step_id,
            final_status,
            after_snapshot=after_snapshot,
            output_payload=result if is_mutating else None,
        )
        return step, result

    async def _execute_shadow_mutation(
        self,
        *,
        run_id: str,
        step_id: str,
        parent_step_id: str | None,
        tool_name: str,
        contract: RecoveryContract,
        operation_type: Literal["create", "update", "delete"],
        arguments: dict[str, Any],
        before_snapshot: SnapshotData | None,
        compensator_name: str | None,
        idempotency_key: str,
    ) -> tuple[ActionLogRecord, dict[str, Any]]:
        """Simulate policy and breaker checks without executing downstream writes."""
        assert before_snapshot is not None
        shadow_status = StepStatus.WOULD_EXECUTE
        reasons: list[str] = []
        block_reason: str | None = None

        async with self._ledger.locked_run_session(run_id) as session:
            requires_approval = False
            if self._policy is not None:
                try:
                    decision = evaluate_policy(
                        self._policy,
                        tool_name,
                        arguments,
                        before_snapshot,
                        run_id=run_id,
                        step_id=step_id,
                    )
                    requires_approval = decision.requires_approval
                    reasons = list(decision.reasons)
                    if self._circuit_breaker is not None:
                        await self._circuit_breaker.check(
                            run_id=run_id,
                            step_id=step_id,
                            tool_name=tool_name,
                            arguments=arguments,
                            before_snapshot=before_snapshot,
                            rule=self._policy.blast_radius,
                            requires_approval=requires_approval,
                            shadow_mode=True,
                            session=session,
                            notify_on_trip=False,
                        )
                except PolicyViolationError as exc:
                    shadow_status = StepStatus.WOULD_BLOCK
                    block_reason = str(exc)

            if shadow_status != StepStatus.WOULD_BLOCK and requires_approval:
                shadow_status = StepStatus.WOULD_REQUIRE_APPROVAL

            preview: dict[str, Any] = {
                "shadow_mode": True,
                "outcome": shadow_status.value,
                "operation_type": operation_type,
                "tool_name": tool_name,
                "target_resource": before_snapshot.target_resource,
                "proposed_arguments": arguments,
                "before_state": before_snapshot.state,
                "reasons": reasons,
                "block_reason": block_reason,
            }
            step = await self._ledger.record_action_intent(
                run_id=run_id,
                step_id=step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                recovery_contract=contract,
                operation_type=operation_type,
                arguments=arguments,
                before_snapshot=before_snapshot,
                compensator_name=compensator_name,
                idempotency_key=idempotency_key,
                output_payload=preview,
                status=shadow_status,
                session=session,
            )
            await session.commit()

        logger.info(
            "Shadow mode intercepted write run_id=%s step_id=%s tool=%s status=%s",
            run_id,
            step.step_id,
            tool_name,
            shadow_status.value,
        )
        return step, preview

    async def _handle_ambiguous_timeout(
        self,
        *,
        run_id: str,
        step: ActionLogRecord,
        tool_name: str,
        arguments: dict[str, Any],
        before_snapshot: SnapshotData | None,
        exc: Exception,
    ) -> None:
        logger.error(
            "Timeout left execution ambiguous run_id=%s step_id=%s tool=%s error=%s",
            run_id,
            step.step_id,
            tool_name,
            exc,
        )
        await self._ledger.transition_step_status(step.step_id, StepStatus.AMBIGUOUS_EXECUTION)

        reconcile_args = dict(arguments)
        if step.idempotency_key:
            reconcile_args["__idempotency_key__"] = step.idempotency_key

        reconciled: SnapshotData | None = None
        if self._reconciler is not None:
            try:
                reconciled = await self._reconciler(tool_name, reconcile_args, step.step_id)
            except Exception as rec_exc:
                logger.error("Reconciler query failed step_id=%s: %s", step.step_id, rec_exc)
        elif self._snapshot_provider is not None:
            try:
                candidate = await self._snapshot_provider.capture(
                    tool_name, reconcile_args, phase="after"
                )
                if step.operation_type == "create":
                    if candidate.state is not None:
                        reconciled = candidate
                elif before_snapshot is not None and not _is_zero_effect_mutation(
                    before_snapshot, candidate
                ):
                    reconciled = candidate
            except Exception as rec_exc:
                logger.error("Fallback snapshot reconciliation failed: %s", rec_exc)

        if reconciled is not None:
            await self._ledger.transition_step_status(
                step.step_id,
                StepStatus.EXECUTED,
                after_snapshot=reconciled,
                output_payload=reconciled.state if step.operation_type == "create" else None,
            )
            raise AmbiguousExecutionError(
                f"Downstream timeout reconciled as EXECUTED for '{tool_name}'; "
                "not re-executing to prevent duplicate mutation.",
                run_id=run_id,
                step_id=step.step_id,
            ) from exc

        raise AmbiguousExecutionError(
            f"Execution timed out in AMBIGUOUS_EXECUTION for '{tool_name}'; "
            "retries blocked until reconciled.",
            run_id=run_id,
            step_id=step.step_id,
        ) from exc

    def _resolve_contract(
        self,
        tool_name: str,
    ) -> tuple[RecoveryContract | None, str | None]:
        if self._policy is not None:
            tool_policy = self._policy.tools.get(tool_name)
            if tool_policy is None:
                return None, None
            return tool_policy.recovery_contract, tool_policy.compensator
        return self._tool_contracts.get(tool_name), self._compensators.get(tool_name)

    def _resolve_operation_type(self, tool_name: str) -> Literal["create", "update", "delete"]:
        if self._policy is not None:
            tool_policy = self._policy.tools.get(tool_name)
            if tool_policy is not None:
                return tool_policy.operation_type
        return self._tool_operation_types.get(tool_name, "update")

    async def _await_crypto_approval(
        self,
        *,
        run_id: str,
        step: ActionLogRecord,
        tool_name: str,
        arguments: dict[str, Any],
        before_snapshot: SnapshotData | None,
        reasons: list[str],
    ) -> None:
        if self._approval_gate is None:
            await self._ledger.transition_step_status(step.step_id, StepStatus.BLOCKED)
            raise ApprovalTimeoutError(
                f"Approval required for '{tool_name}' but no approval gate is configured.",
                run_id=run_id,
                step_id=step.step_id,
            )

        target_resource = _resolve_target_resource(tool_name, before_snapshot)
        expected_hash = compute_action_hash(tool_name, arguments, target_resource)
        await self._ledger.update_run_status(run_id, RunStatus.PAUSED)

        try:
            approval = await self._approval_gate.request_and_wait(
                run_id=run_id,
                step_id=step.step_id,
                tool_name=tool_name,
                arguments=arguments,
                target_resource=target_resource,
                reasons=reasons,
                before_state=before_snapshot.state if before_snapshot is not None else None,
            )
        except Exception:
            await self._ledger.transition_step_status(step.step_id, StepStatus.BLOCKED)
            rolled_back = await self._maybe_rollback_prior_steps(run_id, raise_on_failure=True)
            if not rolled_back:
                await self._ledger.update_run_status(run_id, RunStatus.FAILED)
            raise

        if approval.action_hash != expected_hash or approval.used_at is None:
            await self._ledger.transition_step_status(step.step_id, StepStatus.BLOCKED)
            await self._ledger.update_run_status(run_id, RunStatus.FAILED)
            raise PolicyViolationError(
                "Approval cryptographic binding verification failed.",
                run_id=run_id,
                step_id=step.step_id,
            )

        await self._ledger.update_run_status(run_id, RunStatus.RUNNING)

    async def _maybe_rollback_prior_steps(
        self,
        run_id: str,
        *,
        raise_on_failure: bool = False,
    ) -> bool:
        if self._rollback_engine is None or not self._auto_rollback_on_failure:
            return False
        actions = await self._ledger.get_run_actions(run_id)
        has_executed_mutations = any(
            a.status == StepStatus.EXECUTED and a.recovery_contract != RecoveryContract.READ_ONLY
            for a in actions
        )
        if not has_executed_mutations:
            return False
        await self._rollback_engine.rollback_run(run_id, raise_on_failure=raise_on_failure)
        return True

    async def _record_blocked_intent(
        self,
        *,
        run_id: str,
        step_id: str,
        parent_step_id: str | None,
        tool_name: str,
        contract: RecoveryContract,
        arguments: dict[str, Any],
        before_snapshot: SnapshotData | None = None,
        compensator_name: str | None = None,
    ) -> None:
        async with self._ledger.locked_run_session(run_id) as session:
            await self._ledger.record_action_intent(
                run_id=run_id,
                step_id=step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                recovery_contract=contract,
                arguments=arguments,
                before_snapshot=before_snapshot,
                compensator_name=compensator_name,
                status=StepStatus.BLOCKED,
                session=session,
            )
            await session.commit()

    async def _capture_before_or_block(
        self,
        *,
        run_id: str,
        step_id: str,
        parent_step_id: str | None,
        tool_name: str,
        contract: RecoveryContract,
        arguments: dict[str, Any],
        operation_type: Literal["create", "update", "delete"] = "update",
    ) -> SnapshotData:
        if self._snapshot_provider is None:
            await self._record_blocked_intent(
                run_id=run_id,
                step_id=step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=contract,
                arguments=arguments,
            )
            raise SnapshotCaptureError(
                f"No snapshot provider configured for mutating tool '{tool_name}'.",
                run_id=run_id,
                step_id=step_id,
            )

        try:
            snap = await self._snapshot_provider.capture(tool_name, arguments, phase="before")
            if snap.state is None and operation_type != "create":
                raise SnapshotCaptureError(
                    f"Pre-state snapshot returned null/missing target state for '{tool_name}'.",
                    run_id=run_id,
                    step_id=step_id,
                )
            return snap
        except Exception as exc:
            logger.error(
                "Pre-state snapshot capture failed run_id=%s step_id=%s tool=%s error=%s",
                run_id,
                step_id,
                tool_name,
                redact_text(str(exc)),
            )
            await self._record_blocked_intent(
                run_id=run_id,
                step_id=step_id,
                parent_step_id=parent_step_id,
                tool_name=tool_name,
                contract=contract,
                arguments=arguments,
            )
            raise SnapshotCaptureError(
                f"Failed pre-state snapshot for '{tool_name}': {exc}",
                run_id=run_id,
                step_id=step_id,
            ) from exc

    async def _capture_after_or_fail(
        self,
        *,
        run_id: str,
        step_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> SnapshotData:
        if self._snapshot_provider is None:
            await self._ledger.transition_step_status(step_id, StepStatus.FAILED)
            raise SnapshotCaptureError(
                f"No snapshot provider available after '{tool_name}'.",
                run_id=run_id,
                step_id=step_id,
            )

        try:
            return await self._snapshot_provider.capture(tool_name, arguments, phase="after")
        except Exception as exc:
            logger.error(
                "Post-state snapshot capture failed run_id=%s step_id=%s tool=%s error=%s",
                run_id,
                step_id,
                tool_name,
                exc,
            )
            await self._ledger.transition_step_status(step_id, StepStatus.FAILED)
            raise SnapshotCaptureError(
                f"Failed post-state snapshot for '{tool_name}': {exc}",
                run_id=run_id,
                step_id=step_id,
            ) from exc


def _resolve_target_resource(tool_name: str, before_snapshot: SnapshotData | None) -> str:
    if before_snapshot is not None and before_snapshot.target_resource:
        return before_snapshot.target_resource
    return f"tool:{tool_name}"


def _is_zero_effect_mutation(
    before: SnapshotData | None,
    after: SnapshotData | None,
) -> bool:
    if before is None or after is None:
        return False
    if before.version is not None and after.version is not None:
        return before.version == after.version and before.resolved_hash() == after.resolved_hash()
    b_hash = before.resolved_hash()
    a_hash = after.resolved_hash()
    return b_hash is not None and b_hash == a_hash
