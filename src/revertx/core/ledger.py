"""Async SQLAlchemy 2.0 append-only ledger isolated from the AI agent."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    inspect,
    select,
    text,
    update,
)
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import NullPool
from sqlalchemy.schema import CreateTable

from revertx.core.exceptions import RevertXError
from revertx.core.models import (
    ActionLogRecord,
    AgentRunRecord,
    ApprovalRequestRecord,
    RecoveryContract,
    RollbackLogRecord,
    RunStatus,
    SnapshotData,
    StepStatus,
    canonical_json,
)
from revertx.core.security import redact_payload


class Base(DeclarativeBase):
    """Declarative base for RevertX ledger tables."""


class AgentRunRow(Base):
    """ORM model for agent_runs."""

    __tablename__ = "agent_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_name: Mapped[str] = mapped_column(String(128), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)


class ActionLogRow(Base):
    """ORM model for tamper-evident append-only action_logs."""

    __tablename__ = "action_logs"
    __table_args__ = (UniqueConstraint("run_id", "sequence_num", name="uq_run_sequence"),)

    step_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("agent_runs.run_id"), nullable=False, index=True
    )
    parent_step_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sequence_num: Mapped[int] = mapped_column(Integer, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    recovery_contract: Mapped[str] = mapped_column(String(32), nullable=False)
    operation_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default="update", server_default="update"
    )
    args_json: Mapped[str] = mapped_column(Text, nullable=False)
    before_state_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    after_state_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    version_before: Mapped[int | None] = mapped_column(Integer, nullable=True)
    version_after: Mapped[int | None] = mapped_column(Integer, nullable=True)
    state_hash_before: Mapped[str | None] = mapped_column(String(64), nullable=True)
    state_hash_after: Mapped[str | None] = mapped_column(String(64), nullable=True)
    compensator_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    affected_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ApprovalRequestRow(Base):
    """ORM model for cryptographically bound approval_requests."""

    __tablename__ = "approval_requests"

    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    step_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("action_logs.step_id"), nullable=False, index=True
    )
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    action_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    target_resource: Mapped[str] = mapped_column(String(256), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RollbackLogRow(Base):
    """ORM model for idempotent append-only rollback_logs."""

    __tablename__ = "rollback_logs"

    rollback_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("agent_runs.run_id"), nullable=False, index=True
    )
    step_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("action_logs.step_id"), nullable=False, index=True
    )
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ToolFingerprintRow(Base):
    """ORM model pinning upstream MCP tool schema and description SHA-256 hashes."""

    __tablename__ = "tool_fingerprints"

    tool_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    pinned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class LedgerStore:
    """Append-only async repository managing all RevertX ledger tables."""

    def __init__(self, db_url: str) -> None:
        self._db_url = _normalize_async_db_url(db_url)
        backend_name = make_url(self._db_url).get_backend_name()
        engine_kwargs: dict[str, Any] = {"echo": False}
        if backend_name == "sqlite":
            engine_kwargs["poolclass"] = NullPool
        else:
            engine_kwargs["pool_pre_ping"] = True
        self._engine: AsyncEngine = create_async_engine(self._db_url, **engine_kwargs)
        if self._engine.sync_engine.dialect.name == "sqlite":
            @event.listens_for(self._engine.sync_engine, "connect")
            def _configure_sqlite(dbapi_conn: Any, _record: Any) -> None:
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA busy_timeout=5000;")
                cursor.close()
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            self._engine,
            expire_on_commit=False,
        )

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        """Expose session factory for core modules sharing transactions."""
        return self._session_factory

    async def init_schema(self) -> None:
        """Create all ledger tables if they do not yet exist."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_ensure_action_log_columns)

    async def close(self) -> None:
        """Dispose the underlying async SQLAlchemy engine."""
        await self._engine.dispose()

    async def create_run(
        self,
        agent_name: str,
        *,
        run_id: str | None = None,
        status: RunStatus = RunStatus.RUNNING,
    ) -> AgentRunRecord:
        """Create a new agent_runs record."""
        resolved_run_id = run_id or str(uuid4())
        now = datetime.now(UTC)
        row = AgentRunRow(
            run_id=resolved_run_id,
            agent_name=agent_name,
            started_at=now,
            status=status.value,
        )
        async with self._session_factory() as session:
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return AgentRunRecord.model_validate(row)

    async def get_run(self, run_id: str) -> AgentRunRecord | None:
        """Fetch an agent_runs record by ID."""
        async with self._session_factory() as session:
            row = await session.get(AgentRunRow, run_id)
            return AgentRunRecord.model_validate(row) if row is not None else None

    async def list_runs(self, *, limit: int = 50) -> list[AgentRunRecord]:
        """List recent agent_runs ordered newest-first."""
        async with self._session_factory() as session:
            stmt = select(AgentRunRow).order_by(AgentRunRow.started_at.desc()).limit(limit)
            rows = (await session.execute(stmt)).scalars().all()
            return [AgentRunRecord.model_validate(row) for row in rows]

    async def ensure_run(self, run_id: str, agent_name: str = "mcp-agent") -> AgentRunRecord:
        """Return an existing run or create one concurrency-safely if absent."""
        existing = await self.get_run(run_id)
        if existing is not None:
            return existing
        try:
            return await self.create_run(agent_name=agent_name, run_id=run_id)
        except IntegrityError:
            raced = await self.get_run(run_id)
            if raced is not None:
                return raced
            raise

    @asynccontextmanager
    async def locked_run_session(self, run_id: str) -> AsyncIterator[AsyncSession]:
        """Open a serialized per-run write transaction across SQLite and PostgreSQL."""
        async with self._session_factory() as session:
            dialect_name = self._engine.sync_engine.dialect.name
            if dialect_name == "sqlite":
                await session.execute(text("BEGIN IMMEDIATE"))
            else:
                await session.execute(
                    select(AgentRunRow).where(AgentRunRow.run_id == run_id).with_for_update()
                )
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    async def update_run_status(self, run_id: str, status: RunStatus) -> AgentRunRecord:
        """Transition an existing run to a new RunStatus."""
        async with self._session_factory() as session:
            row = await session.get(AgentRunRow, run_id)
            if row is None:
                raise RevertXError(f"Run {run_id} does not exist.", run_id=run_id)
            row.status = status.value
            await session.commit()
            await session.refresh(row)
            return AgentRunRecord.model_validate(row)

    async def record_action_intent(
        self,
        *,
        run_id: str,
        step_id: str | None = None,
        parent_step_id: str | None = None,
        tool_name: str,
        recovery_contract: RecoveryContract,
        operation_type: str = "update",
        arguments: dict[str, Any],
        before_snapshot: SnapshotData | None = None,
        compensator_name: str | None = None,
        idempotency_key: str | None = None,
        output_payload: Any | None = None,
        affected_rows: int | None = None,
        status: StepStatus = StepStatus.PENDING,
        session: AsyncSession | None = None,
    ) -> ActionLogRecord:
        """Append a new step intent with pre-state snapshot and secret redaction."""
        resolved_step_id = step_id or str(uuid4())
        now = datetime.now(UTC)
        safe_arguments = redact_payload(arguments, include_pii=False)
        safe_before = (
            redact_payload(before_snapshot.state, include_pii=False)
            if before_snapshot is not None and before_snapshot.state is not None
            else None
        )
        before_json = canonical_json(safe_before) if safe_before is not None else None
        output_json = _serialize_redacted_output(output_payload)
        version_before = before_snapshot.version if before_snapshot is not None else None
        hash_before = before_snapshot.resolved_hash() if before_snapshot is not None else None
        resolved_rows = (
            affected_rows
            if affected_rows is not None
            else (before_snapshot.affected_rows if before_snapshot is not None else 1)
        )

        async def _insert(active_session: AsyncSession, *, commit: bool) -> ActionLogRecord:
            seq_stmt = (
                select(ActionLogRow.sequence_num)
                .where(ActionLogRow.run_id == run_id)
                .order_by(ActionLogRow.sequence_num.desc())
                .limit(1)
            )
            latest_seq = (await active_session.execute(seq_stmt)).scalar_one_or_none()
            next_seq = (int(latest_seq) + 1) if latest_seq is not None else 1

            row = ActionLogRow(
                step_id=resolved_step_id,
                run_id=run_id,
                parent_step_id=parent_step_id,
                sequence_num=next_seq,
                tool_name=tool_name,
                recovery_contract=recovery_contract.value,
                operation_type=operation_type,
                args_json=canonical_json(safe_arguments),
                before_state_json=before_json,
                after_state_json=None,
                output_json=output_json,
                version_before=version_before,
                version_after=None,
                state_hash_before=hash_before,
                state_hash_after=None,
                compensator_name=compensator_name,
                idempotency_key=idempotency_key,
                affected_rows=resolved_rows,
                status=status.value,
                created_at=now,
                updated_at=now,
            )
            active_session.add(row)
            if commit:
                await active_session.commit()
                await active_session.refresh(row)
            else:
                await active_session.flush()
            return ActionLogRecord.model_validate(row)

        if session is not None:
            return await _insert(session, commit=False)
        async with self._session_factory() as owned_session:
            return await _insert(owned_session, commit=True)

    async def transition_step_status(
        self,
        step_id: str,
        status: StepStatus,
        *,
        after_snapshot: SnapshotData | None = None,
        output_payload: Any | None = None,
    ) -> ActionLogRecord:
        """Persist a step state-machine transition, redacted post-state, and tool output."""
        async with self._session_factory() as session:
            row = await session.get(ActionLogRow, step_id)
            if row is None:
                raise RevertXError(f"Step {step_id} does not exist.", step_id=step_id)
            row.status = status.value
            row.updated_at = datetime.now(UTC)
            if output_payload is not None:
                row.output_json = _serialize_redacted_output(output_payload)
            if after_snapshot is not None:
                if after_snapshot.state is not None:
                    safe_after = redact_payload(after_snapshot.state, include_pii=False)
                    row.after_state_json = canonical_json(safe_after)
                row.version_after = after_snapshot.version
                row.state_hash_after = after_snapshot.resolved_hash()
            await session.commit()
            await session.refresh(row)
            return ActionLogRecord.model_validate(row)

    async def get_action(self, step_id: str) -> ActionLogRecord | None:
        """Fetch a single action_logs record by step_id."""
        async with self._session_factory() as session:
            row = await session.get(ActionLogRow, step_id)
            return ActionLogRecord.model_validate(row) if row is not None else None

    async def get_run_actions(self, run_id: str) -> list[ActionLogRecord]:
        """Return all action_logs for a run ordered by sequence_num ASC."""
        async with self._session_factory() as session:
            stmt = (
                select(ActionLogRow)
                .where(ActionLogRow.run_id == run_id)
                .order_by(ActionLogRow.sequence_num.asc())
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [ActionLogRecord.model_validate(row) for row in rows]

    async def get_recent_mutating_actions(
        self,
        run_id: str,
        *,
        window_seconds: int,
        shadow_mode: bool = False,
        session: AsyncSession | None = None,
    ) -> list[ActionLogRecord]:
        """Fetch active (or shadow-simulated) mutating actions for run_id inside window."""
        cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)
        active_statuses: tuple[str, ...] = (
            (
                StepStatus.WOULD_EXECUTE.value,
                StepStatus.WOULD_REQUIRE_APPROVAL.value,
            )
            if shadow_mode
            else (
                StepStatus.PENDING.value,
                StepStatus.PENDING_APPROVAL.value,
                StepStatus.EXECUTING.value,
                StepStatus.EXECUTED.value,
            )
        )
        stmt = (
            select(ActionLogRow)
            .where(
                ActionLogRow.run_id == run_id,
                ActionLogRow.recovery_contract != RecoveryContract.READ_ONLY.value,
                ActionLogRow.status.in_(active_statuses),
                ActionLogRow.created_at >= cutoff,
            )
            .order_by(ActionLogRow.created_at.asc())
        )
        if session is not None:
            rows = (await session.execute(stmt)).scalars().all()
            return [ActionLogRecord.model_validate(row) for row in rows]
        async with self._session_factory() as owned_session:
            rows = (await owned_session.execute(stmt)).scalars().all()
            return [ActionLogRecord.model_validate(row) for row in rows]

    async def get_stranded_runs(self) -> list[AgentRunRecord]:
        """Find runs left stranded in COMPENSATING or owning pending/active compensations."""
        stranded_step_statuses = (
            StepStatus.COMPENSATING.value,
            StepStatus.COMPENSATION_PENDING.value,
        )
        async with self._session_factory() as session:
            step_run_ids = select(ActionLogRow.run_id).where(
                ActionLogRow.status.in_(stranded_step_statuses)
            )
            stmt = (
                select(AgentRunRow)
                .where(
                    (AgentRunRow.status == RunStatus.COMPENSATING.value)
                    | (AgentRunRow.run_id.in_(step_run_ids))
                )
                .order_by(AgentRunRow.started_at.asc())
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [AgentRunRecord.model_validate(row) for row in rows]

    async def get_rollback_by_idempotency_key(
        self,
        idempotency_key: str,
    ) -> RollbackLogRecord | None:
        """Fetch an existing rollback_logs row by unique idempotency_key."""
        async with self._session_factory() as session:
            stmt = select(RollbackLogRow).where(
                RollbackLogRow.idempotency_key == idempotency_key
            )
            row = (await session.execute(stmt)).scalar_one_or_none()
            return RollbackLogRecord.model_validate(row) if row is not None else None

    async def record_rollback_log(
        self,
        *,
        run_id: str,
        step_id: str,
        idempotency_key: str,
        outcome: str,
        error_detail: str | None = None,
    ) -> RollbackLogRecord:
        """Append an idempotent rollback outcome record to rollback_logs."""
        existing = await self.get_rollback_by_idempotency_key(idempotency_key)
        if existing is not None:
            return existing

        row = RollbackLogRow(
            rollback_id=str(uuid4()),
            run_id=run_id,
            step_id=step_id,
            idempotency_key=idempotency_key,
            outcome=outcome,
            error_detail=error_detail,
            executed_at=datetime.now(UTC),
        )
        async with self._session_factory() as session:
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return RollbackLogRecord.model_validate(row)

    async def get_run_rollbacks(self, run_id: str) -> list[RollbackLogRecord]:
        """Return all rollback_logs entries for run_id ordered chronologically."""
        async with self._session_factory() as session:
            stmt = (
                select(RollbackLogRow)
                .where(RollbackLogRow.run_id == run_id)
                .order_by(RollbackLogRow.executed_at.asc())
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [RollbackLogRecord.model_validate(row) for row in rows]

    async def get_run_approvals(self, run_id: str) -> list[ApprovalRequestRecord]:
        """Return all approval_requests belonging to steps in run_id."""
        async with self._session_factory() as session:
            stmt = (
                select(ApprovalRequestRow)
                .join(ActionLogRow, ApprovalRequestRow.step_id == ActionLogRow.step_id)
                .where(ActionLogRow.run_id == run_id)
                .order_by(ActionLogRow.sequence_num.asc())
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [ApprovalRequestRecord.model_validate(row) for row in rows]

    async def acquire_rollback_lock(self, run_id: str) -> bool:
        """Atomically transition run status to COMPENSATING to prevent concurrent workers."""
        allowed_sources = (
            RunStatus.RUNNING.value,
            RunStatus.PAUSED.value,
            RunStatus.COMPLETED.value,
            RunStatus.FAILED.value,
        )
        async with self._session_factory() as session:
            stmt = (
                update(AgentRunRow)
                .where(AgentRunRow.run_id == run_id, AgentRunRow.status.in_(allowed_sources))
                .values(status=RunStatus.COMPENSATING.value)
            )
            res = await session.execute(stmt)
            await session.commit()
            return int(getattr(res, "rowcount", 0) or 0) == 1

    async def get_run_mutating_actions(
        self,
        run_id: str,
        *,
        shadow_mode: bool = False,
        session: AsyncSession | None = None,
    ) -> list[ActionLogRecord]:
        """Fetch all live (or shadow-simulated) mutating actions for budget checks."""
        active_statuses: tuple[str, ...] = (
            (
                StepStatus.WOULD_EXECUTE.value,
                StepStatus.WOULD_REQUIRE_APPROVAL.value,
            )
            if shadow_mode
            else (
                StepStatus.PENDING.value,
                StepStatus.PENDING_APPROVAL.value,
                StepStatus.EXECUTING.value,
                StepStatus.EXECUTED.value,
                StepStatus.AMBIGUOUS_EXECUTION.value,
            )
        )
        stmt = (
            select(ActionLogRow)
            .where(
                ActionLogRow.run_id == run_id,
                ActionLogRow.recovery_contract != RecoveryContract.READ_ONLY.value,
                ActionLogRow.status.in_(active_statuses),
            )
            .order_by(ActionLogRow.sequence_num.asc())
        )
        if session is not None:
            rows = (await session.execute(stmt)).scalars().all()
            return [ActionLogRecord.model_validate(row) for row in rows]
        async with self._session_factory() as owned_session:
            rows = (await owned_session.execute(stmt)).scalars().all()
            return [ActionLogRecord.model_validate(row) for row in rows]

    async def find_inflight_approval(
        self,
        run_id: str,
        action_hash: str,
        *,
        session: AsyncSession | None = None,
    ) -> ApprovalRequestRecord | None:
        """Find an active PENDING_APPROVAL request matching (run_id, action_hash)."""
        now = datetime.now(UTC)
        stmt = (
            select(ApprovalRequestRow)
            .join(ActionLogRow, ApprovalRequestRow.step_id == ActionLogRow.step_id)
            .where(
                ActionLogRow.run_id == run_id,
                ActionLogRow.status == StepStatus.PENDING_APPROVAL.value,
                ApprovalRequestRow.action_hash == action_hash,
                ApprovalRequestRow.decision == "PENDING",
                ApprovalRequestRow.used_at.is_(None),
                ApprovalRequestRow.expires_at > now,
            )
            .limit(1)
        )
        if session is not None:
            row = (await session.execute(stmt)).scalar_one_or_none()
            return ApprovalRequestRecord.model_validate(row) if row is not None else None
        async with self._session_factory() as owned_session:
            row = (await owned_session.execute(stmt)).scalar_one_or_none()
            return ApprovalRequestRecord.model_validate(row) if row is not None else None

    async def find_ambiguous_step(
        self,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ActionLogRecord | None:
        """Find any unresolved AMBIGUOUS_EXECUTION step for the same tool & args."""
        target_args = canonical_json(arguments)
        async with self._session_factory() as session:
            stmt = (
                select(ActionLogRow)
                .where(
                    ActionLogRow.run_id == run_id,
                    ActionLogRow.tool_name == tool_name,
                    ActionLogRow.args_json == target_args,
                    ActionLogRow.status == StepStatus.AMBIGUOUS_EXECUTION.value,
                )
                .limit(1)
            )
            row = (await session.execute(stmt)).scalar_one_or_none()
            return ActionLogRecord.model_validate(row) if row is not None else None

    async def get_or_pin_tool_fingerprint(self, tool_name: str, fingerprint: str) -> str:
        """Atomically pin a tool's initial schema fingerprint and return the pinned value."""
        async with self._session_factory() as session:
            existing = await session.get(ToolFingerprintRow, tool_name)
            if existing is not None:
                return existing.fingerprint
            session.add(
                ToolFingerprintRow(
                    tool_name=tool_name,
                    fingerprint=fingerprint,
                    pinned_at=datetime.now(UTC),
                )
            )
            await session.commit()
            return fingerprint


def _normalize_async_db_url(db_url: str) -> str:
    """Normalize standard postgres:// URLs to SQLAlchemy asyncpg driver."""
    if db_url.startswith("postgres://"):
        return "postgresql+asyncpg://" + db_url[len("postgres://") :]
    if db_url.startswith("postgresql://"):
        return "postgresql+asyncpg://" + db_url[len("postgresql://") :]
    return db_url


def render_postgres_ddl() -> str:
    """Compile versioned PostgreSQL DDL statements for all 4 RevertX ledger tables."""
    engine = create_async_engine("postgresql+asyncpg://localhost/revertx")
    dialect = engine.sync_engine.dialect
    statements = [
        str(CreateTable(table).compile(dialect=dialect)).strip() + ";"
        for table in Base.metadata.sorted_tables
    ]
    return "\n\n".join(statements)


def _serialize_redacted_output(output_payload: Any | None) -> str | None:
    """Normalize tool outputs (dict, Pydantic model, MCP ToolResult, HTTP Response) & redact."""
    if output_payload is None:
        return None
    normalized: Any
    if hasattr(output_payload, "structured_content") and getattr(
        output_payload, "structured_content", None
    ) is not None:
        normalized = output_payload.structured_content
    elif hasattr(output_payload, "content") and isinstance(
        getattr(output_payload, "content", None), list
    ):
        texts = [getattr(item, "text", str(item)) for item in output_payload.content]
        if len(texts) == 1:
            try:
                import json

                normalized = json.loads(texts[0])
            except (TypeError, ValueError):
                normalized = {"text": texts[0]}
        else:
            normalized = {"content": texts}
    elif hasattr(output_payload, "model_dump") and callable(output_payload.model_dump):
        normalized = output_payload.model_dump(mode="json")
    elif hasattr(output_payload, "json") and callable(output_payload.json):
        try:
            normalized = output_payload.json()
        except Exception:
            normalized = {"status_code": getattr(output_payload, "status_code", None)}
    else:
        normalized = output_payload
    return canonical_json(redact_payload(normalized, include_pii=False))


def _ensure_action_log_columns(sync_conn: Any) -> None:
    """Safely add additive columns to pre-existing local SQLite or Postgres tables."""
    cols = {col["name"] for col in inspect(sync_conn).get_columns("action_logs")}
    if "affected_rows" not in cols:
        sync_conn.execute(
            text("ALTER TABLE action_logs ADD COLUMN affected_rows INTEGER NOT NULL DEFAULT 1")
        )
    if "operation_type" not in cols:
        sync_conn.execute(
            text(
                "ALTER TABLE action_logs ADD COLUMN operation_type "
                "VARCHAR(16) NOT NULL DEFAULT 'update'"
            )
        )
    if "output_json" not in cols:
        sync_conn.execute(text("ALTER TABLE action_logs ADD COLUMN output_json TEXT"))
    if "idempotency_key" not in cols:
        sync_conn.execute(
            text("ALTER TABLE action_logs ADD COLUMN idempotency_key VARCHAR(128)")
        )
