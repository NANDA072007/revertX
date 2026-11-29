"""Pydantic v2 domain models, enums, and canonical hashing helpers for RevertX."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field


class RecoveryContract(StrEnum):
    """Explicit 4-state recovery contract (plus READ_ONLY) for every tool."""

    READ_ONLY = "read_only"
    TRANSACTIONAL = "transactional"
    COMPENSATABLE = "compensatable"
    IRREVERSIBLE = "irreversible"
    UNSUPPORTED = "unsupported"


class RunStatus(StrEnum):
    """Lifecycle states for an agent execution session."""

    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    COMPENSATING = "COMPENSATING"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


class StepStatus(StrEnum):
    """Durable state machine for an individual action step in the ledger."""

    PENDING = "PENDING"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    BLOCKED = "BLOCKED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    ZERO_EFFECT = "ZERO_EFFECT"
    AMBIGUOUS_EXECUTION = "AMBIGUOUS_EXECUTION"
    FAILED = "FAILED"
    COMPENSATION_PENDING = "COMPENSATION_PENDING"
    COMPENSATING = "COMPENSATING"
    COMPENSATED = "COMPENSATED"
    COMPENSATION_FAILED = "COMPENSATION_FAILED"
    ROLLBACK_CONFLICT = "ROLLBACK_CONFLICT"
    WOULD_EXECUTE = "WOULD_EXECUTE"
    WOULD_REQUIRE_APPROVAL = "WOULD_REQUIRE_APPROVAL"
    WOULD_BLOCK = "WOULD_BLOCK"


class ApprovalDecision(StrEnum):
    """Single-use human approval state."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-like payload deterministically for hashing and ledger storage."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_state_hash(state: dict[str, Any] | None) -> str | None:
    """Compute a deterministic SHA-256 digest for OCC fallback when version is absent."""
    if state is None:
        return None
    return hashlib.sha256(canonical_json(state).encode("utf-8")).hexdigest()


class SnapshotData(BaseModel):
    """Pre-state or post-state snapshot captured outside the agent's context."""

    target_resource: str | None = None
    state: dict[str, Any] | None = None
    version: int | None = None
    state_hash: str | None = None
    affected_rows: int = Field(default=1, ge=0)

    def resolved_hash(self) -> str | None:
        """Return explicit state_hash or compute canonical SHA-256 from state."""
        return self.state_hash or compute_state_hash(self.state)


class SnapshotProvider(Protocol):
    """Protocol implemented by target integrations to capture pre/post record state."""

    async def capture(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        phase: Literal["before", "after"] = "before",
    ) -> SnapshotData:
        """Return current state and version/hash for the resource targeted by tool_name."""


class AgentRunRecord(BaseModel):
    """Ledger representation of an agent run."""

    model_config = ConfigDict(from_attributes=True)

    run_id: str
    agent_name: str
    started_at: datetime
    status: RunStatus


class ActionLogRecord(BaseModel):
    """Ledger representation of a single intercepted step and its OCC snapshots."""

    model_config = ConfigDict(from_attributes=True)

    step_id: str
    run_id: str
    parent_step_id: str | None = None
    sequence_num: int
    tool_name: str
    recovery_contract: RecoveryContract
    operation_type: Literal["create", "update", "delete"] = "update"
    args_json: str
    before_state_json: str | None = None
    after_state_json: str | None = None
    output_json: str | None = None
    version_before: int | None = None
    version_after: int | None = None
    state_hash_before: str | None = None
    state_hash_after: str | None = None
    compensator_name: str | None = None
    idempotency_key: str | None = None
    affected_rows: int = 1
    status: StepStatus
    created_at: datetime
    updated_at: datetime


class ApprovalRequestRecord(BaseModel):
    """Ledger representation of a cryptographically bound approval request."""

    model_config = ConfigDict(from_attributes=True)

    approval_id: str
    step_id: str
    channel: str
    action_hash: str
    target_resource: str
    decision: ApprovalDecision
    decided_by: str | None = None
    expires_at: datetime
    used_at: datetime | None = None


class RollbackLogRecord(BaseModel):
    """Ledger representation of a compensating rollback attempt."""

    model_config = ConfigDict(from_attributes=True)

    rollback_id: str
    run_id: str
    step_id: str
    idempotency_key: str
    outcome: str
    error_detail: str | None = None
    executed_at: datetime
