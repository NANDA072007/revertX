"""Explicit domain exceptions for RevertX fail-closed safety guarantees."""

from __future__ import annotations


class RevertXError(Exception):
    """Base exception for all RevertX safety, ledger, and proxy errors."""

    def __init__(
        self,
        message: str,
        *,
        run_id: str | None = None,
        step_id: str | None = None,
    ) -> None:
        self.run_id = run_id
        self.step_id = step_id
        super().__init__(message)


class PolicyViolationError(RevertXError):
    """Raised when policy.yaml is missing/invalid, a tool is unclassified, or limits trip."""


class SnapshotCaptureError(RevertXError):
    """Raised when pre-state or post-state snapshot capture fails (fail-closed)."""


class ApprovalTimeoutError(RevertXError):
    """Raised when a human approval request expires or is rejected."""


class ApprovalPendingError(ApprovalTimeoutError):
    """Raised when an identical in-flight approval already exists (deduplicated retry)."""

    def __init__(
        self,
        message: str,
        *,
        approval_id: str,
        action_hash: str,
        run_id: str | None = None,
        step_id: str | None = None,
    ) -> None:
        self.approval_id = approval_id
        self.action_hash = action_hash
        super().__init__(message, run_id=run_id, step_id=step_id)


class AmbiguousExecutionError(RevertXError):
    """Raised when a downstream write times out leaving execution state ambiguous."""


class RollbackError(RevertXError):
    """Raised when reverse-DAG compensating rollback encounters drift or failure."""


class OCCConflictError(RollbackError):
    """Raised when an atomic OCC check detects concurrent modification."""


class RevertXConfigurationError(RevertXError):
    """Raised when a required adapter, tool snapshotter, or runtime wiring is misconfigured."""
