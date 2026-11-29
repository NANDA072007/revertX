"""Deterministic policy loader, 4-state recovery contract validator, and record checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from revertx.core.exceptions import PolicyViolationError
from revertx.core.models import RecoveryContract, SnapshotData


class VerificationPolicy(BaseModel):
    """Post-compensation verification policy."""

    model_config = ConfigDict(extra="forbid")

    required: bool = False


class PreconditionPolicy(BaseModel):
    """Deterministic business-record integrity preconditions checked before execution."""

    model_config = ConfigDict(extra="forbid")

    require_verified_order: bool = False
    require_payment_record: bool = False
    allow_refund_exceeding_order_amount: bool = True


class BlastRadiusRule(BaseModel):
    """Sliding-window blast-radius rate and volume thresholds."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(default=60, ge=1)
    max_writes_per_window: int = Field(default=5, ge=1)
    max_rows_per_window: int = Field(default=5, ge=1)
    max_amount_per_window: float | None = Field(default=None, gt=0)
    max_amount_per_run: float | None = Field(default=None, gt=0)


class ToolPolicy(BaseModel):
    """Deterministic safety contract and threshold configuration for one tool."""

    model_config = ConfigDict(extra="forbid")

    recovery_contract: RecoveryContract
    operation_type: Literal["create", "update", "delete"] = "update"
    created_id_field: str | None = None
    compensator: str | None = None
    require_approval: bool = False
    approval_required_above: float | None = Field(default=None, ge=0)
    max_rows_per_call: int | None = Field(default=None, ge=1)
    preconditions: PreconditionPolicy = Field(default_factory=PreconditionPolicy)
    verification: VerificationPolicy = Field(default_factory=VerificationPolicy)

    @model_validator(mode="after")
    def _validate_compensator_contract(self) -> ToolPolicy:
        recoverable = (RecoveryContract.TRANSACTIONAL, RecoveryContract.COMPENSATABLE)
        if self.recovery_contract in recoverable and not self.compensator:
            raise ValueError(
                f"Tool with recovery_contract '{self.recovery_contract.value}' "
                "must define a compensator."
            )
        return self


class PolicyConfig(BaseModel):
    """Root policy.yaml schema validated strictly by Pydantic v2."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(default=1, ge=1)
    fail_closed: bool = True
    shadow_mode: bool = False
    default_approval_timeout_seconds: int = Field(default=120, ge=1)
    blast_radius: BlastRadiusRule = Field(default_factory=BlastRadiusRule)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _enforce_fail_closed(self) -> PolicyConfig:
        if not self.fail_closed:
            raise ValueError("fail_closed must remain true; fail-open policies are prohibited.")
        return self


class PolicyDecision(BaseModel):
    """Deterministic evaluation outcome for an incoming tool call."""

    tool_policy: ToolPolicy
    requires_approval: bool = False
    reasons: list[str] = Field(default_factory=list)


def load_policy(path: Path | str) -> PolicyConfig:
    """Load and validate policy.yaml, raising PolicyViolationError on any error."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyViolationError(f"Policy file not found at '{policy_path}'; failing closed.")

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyViolationError(
            f"Failed to parse policy file '{policy_path}': {exc}"
        ) from exc

    if not isinstance(raw_data, dict):
        raise PolicyViolationError(
            f"Policy file '{policy_path}' must contain a YAML mapping at top level."
        )

    try:
        return PolicyConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise PolicyViolationError(
            f"Policy schema validation failed for '{policy_path}': {exc}"
        ) from exc


def evaluate_policy(
    policy: PolicyConfig,
    tool_name: str,
    arguments: dict[str, Any],
    before_snapshot: SnapshotData | None,
    *,
    run_id: str | None = None,
    step_id: str | None = None,
) -> PolicyDecision:
    """Evaluate recovery contract, row limits, thresholds, and deterministic record checks."""
    tool_policy = policy.tools.get(tool_name)
    if tool_policy is None:
        raise PolicyViolationError(
            f"Tool '{tool_name}' is unclassified in policy.yaml; failing closed.",
            run_id=run_id,
            step_id=step_id,
        )

    if tool_policy.recovery_contract == RecoveryContract.READ_ONLY:
        return PolicyDecision(tool_policy=tool_policy, requires_approval=False, reasons=[])

    if before_snapshot is None:
        raise PolicyViolationError(
            f"Pre-state snapshot required for mutating tool '{tool_name}'.",
            run_id=run_id,
            step_id=step_id,
        )

    if (
        tool_policy.max_rows_per_call is not None
        and before_snapshot.affected_rows > tool_policy.max_rows_per_call
    ):
        raise PolicyViolationError(
            f"Tool '{tool_name}' targets {before_snapshot.affected_rows} rows, "
            f"exceeding max_rows_per_call ({tool_policy.max_rows_per_call}).",
            run_id=run_id,
            step_id=step_id,
        )

    reasons: list[str] = []
    requires_approval = tool_policy.require_approval

    _validate_record_preconditions(
        tool_policy=tool_policy,
        tool_name=tool_name,
        arguments=arguments,
        before_snapshot=before_snapshot,
        reasons=reasons,
        run_id=run_id,
        step_id=step_id,
    )
    if reasons:
        requires_approval = True

    if tool_policy.approval_required_above is not None and "amount" in arguments:
        amount = _parse_positive_amount(
            arguments["amount"],
            tool_name=tool_name,
            run_id=run_id,
            step_id=step_id,
        )
        if amount > tool_policy.approval_required_above:
            requires_approval = True
            reasons.append(
                f"Amount {amount:.2f} exceeds approval_required_above "
                f"({tool_policy.approval_required_above:.2f})."
            )

    if tool_policy.recovery_contract == RecoveryContract.UNSUPPORTED:
        requires_approval = True
        reasons.append(
            f"Tool '{tool_name}' has recovery_contract=unsupported (cannot be auto-undone)."
        )

    return PolicyDecision(
        tool_policy=tool_policy,
        requires_approval=requires_approval,
        reasons=reasons,
    )


def _validate_record_preconditions(
    *,
    tool_policy: ToolPolicy,
    tool_name: str,
    arguments: dict[str, Any],
    before_snapshot: SnapshotData,
    reasons: list[str],
    run_id: str | None,
    step_id: str | None,
) -> None:
    pre = tool_policy.preconditions
    state = before_snapshot.state or {}

    if pre.require_verified_order:
        order_id = state.get("order_id")
        status = str(state.get("status", "")).strip()
        if order_id is None or not status:
            raise PolicyViolationError(
                f"Business-record check failed for '{tool_name}': verified order required.",
                run_id=run_id,
                step_id=step_id,
            )

    if pre.require_payment_record:
        raw_paid = state.get("amount")
        try:
            paid_amount = float(raw_paid) if raw_paid is not None else 0.0
        except (TypeError, ValueError):
            paid_amount = 0.0
        if paid_amount <= 0.0:
            raise PolicyViolationError(
                f"Business-record check failed for '{tool_name}': "
                "positive payment record required.",
                run_id=run_id,
                step_id=step_id,
            )

    if not pre.allow_refund_exceeding_order_amount and "amount" in arguments:
        requested = _parse_positive_amount(
            arguments["amount"],
            tool_name=tool_name,
            run_id=run_id,
            step_id=step_id,
        )
        paid_amount = float(state.get("amount", 0.0))
        already_refunded = float(state.get("refunded_amount", 0.0))
        if requested + already_refunded > paid_amount:
            reasons.append(
                f"Requested refund ({requested:.2f}) + prior refunds ({already_refunded:.2f}) "
                f"exceeds verified order payment ({paid_amount:.2f})."
            )


def _parse_positive_amount(
    raw_value: Any,
    *,
    tool_name: str,
    run_id: str | None,
    step_id: str | None,
) -> float:
    try:
        value = float(raw_value)
    except (TypeError, ValueError) as exc:
        raise PolicyViolationError(
            f"Invalid numeric amount '{raw_value}' for tool '{tool_name}'.",
            run_id=run_id,
            step_id=step_id,
        ) from exc
    if value <= 0:
        raise PolicyViolationError(
            f"Amount must be positive for tool '{tool_name}', got {value}.",
            run_id=run_id,
            step_id=step_id,
        )
    return value
