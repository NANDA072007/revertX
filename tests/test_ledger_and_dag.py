"""Tests for Milestone 2: durable ledger, OCC snapshots, DAG ordering, and engine."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DEMO_COMPENSATORS, DEMO_TOOL_CONTRACTS, DemoStoreSnapshotProvider
from demo_store.tools import get_order, list_orders
from fastmcp import Client
from fastmcp.exceptions import ToolError
from sqlalchemy import inspect

from revertx.adapters.mcp_proxy import create_mcp_proxy
from revertx.core.dag import reverse_execution_order, topological_execution_order
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import PolicyViolationError, RevertXError, SnapshotCaptureError
from revertx.core.ledger import ApprovalRequestRow, LedgerStore, RollbackLogRow
from revertx.core.models import (
    ActionLogRecord,
    ApprovalDecision,
    RecoveryContract,
    RunStatus,
    SnapshotData,
    StepStatus,
    compute_state_hash,
)


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


async def test_ledger_schema_tables_and_append_only_api(tmp_path: Path) -> None:
    """Verify all 4 core tables exist with OCC & crypto approval columns and no delete API."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger.db"))
    await ledger.init_schema()

    try:
        async with ledger._engine.connect() as conn:
            table_names = set(await conn.run_sync(lambda sync: inspect(sync).get_table_names()))
            assert table_names == {
                "agent_runs",
                "action_logs",
                "approval_requests",
                "rollback_logs",
                "tool_fingerprints",
            }
            action_cols = {
                col["name"]
                for col in await conn.run_sync(
                    lambda sync: inspect(sync).get_columns("action_logs")
                )
            }
            assert {
                "recovery_contract",
                "before_state_json",
                "after_state_json",
                "version_before",
                "version_after",
                "state_hash_before",
                "state_hash_after",
            }.issubset(action_cols)

            approval_cols = {
                col["name"]
                for col in await conn.run_sync(
                    lambda sync: inspect(sync).get_columns("approval_requests")
                )
            }
            assert {"action_hash", "target_resource", "used_at", "expires_at"}.issubset(
                approval_cols
            )

        assert not hasattr(ledger, "delete_action")
        assert not hasattr(ledger, "delete_rollback")
    finally:
        await ledger.close()


async def test_ledger_state_transitions_and_stranded_runs_query(tmp_path: Path) -> None:
    """Verify durable step transitions, OCC snapshot fields, and stranded run detection."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "transitions.db"))
    await ledger.init_schema()

    try:
        run = await ledger.create_run("ops-agent", run_id="run-stranded-1")
        before = SnapshotData(
            target_resource="order:402",
            state={"order_id": 402, "status": "Shipped"},
            version=1,
        )
        step = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="update_order_status",
            recovery_contract=RecoveryContract.COMPENSATABLE,
            arguments={"order_id": 402, "new_status": "Cancelled"},
            before_snapshot=before,
            compensator_name="update_order_status",
        )
        assert step.status == StepStatus.PENDING
        assert step.version_before == 1
        assert step.state_hash_before == compute_state_hash(before.state)

        step = await ledger.transition_step_status(step.step_id, StepStatus.EXECUTING)
        assert step.status == StepStatus.EXECUTING

        after = SnapshotData(
            target_resource="order:402",
            state={"order_id": 402, "status": "Cancelled"},
            version=2,
        )
        step = await ledger.transition_step_status(
            step.step_id,
            StepStatus.EXECUTED,
            after_snapshot=after,
        )
        assert step.status == StepStatus.EXECUTED
        assert step.version_after == 2
        assert step.state_hash_after == compute_state_hash(after.state)

        # Verify approval_requests & rollback_logs ORM rows persist cleanly
        async with ledger.session_factory() as session:
            session.add(
                ApprovalRequestRow(
                    approval_id="app-1",
                    step_id=step.step_id,
                    channel="telegram",
                    action_hash="a" * 64,
                    target_resource="order:402",
                    decision=ApprovalDecision.PENDING.value,
                    expires_at=datetime.now(UTC) + timedelta(minutes=2),
                )
            )
            session.add(
                RollbackLogRow(
                    rollback_id="rb-1",
                    run_id=run.run_id,
                    step_id=step.step_id,
                    idempotency_key=f"{run.run_id}:{step.step_id}:rollback",
                    outcome="COMPENSATED",
                    executed_at=datetime.now(UTC),
                )
            )
            await session.commit()

        await ledger.transition_step_status(step.step_id, StepStatus.COMPENSATING)
        await ledger.update_run_status(run.run_id, RunStatus.COMPENSATING)
        stranded = await ledger.get_stranded_runs()
        assert [r.run_id for r in stranded] == ["run-stranded-1"]
    finally:
        await ledger.close()


def _make_step(
    step_id: str,
    seq: int,
    parent_step_id: str | None = None,
) -> ActionLogRecord:
    now = datetime.now(UTC)
    return ActionLogRecord(
        step_id=step_id,
        run_id="run-dag",
        parent_step_id=parent_step_id,
        sequence_num=seq,
        tool_name="update_order_status",
        recovery_contract=RecoveryContract.COMPENSATABLE,
        args_json="{}",
        status=StepStatus.EXECUTED,
        created_at=now,
        updated_at=now,
    )


def test_dag_reverse_topological_ordering_and_cycle_rejection() -> None:
    """Verify branching DAG sorts parent-before-child forward and child-before-parent reverse."""
    s1 = _make_step("s1", 1, None)
    s2 = _make_step("s2", 2, "s1")
    s3 = _make_step("s3", 3, "s1")
    s4 = _make_step("s4", 4, "s2")

    # Pass intentionally shuffled input to confirm deterministic topological ordering
    forward = topological_execution_order([s4, s2, s3, s1])
    assert [s.step_id for s in forward] == ["s1", "s2", "s3", "s4"]

    reverse = reverse_execution_order([s4, s2, s3, s1])
    assert [s.step_id for s in reverse] == ["s4", "s3", "s2", "s1"]

    # Cycle detection
    c1 = _make_step("c1", 1, "c2")
    c2 = _make_step("c2", 2, "c1")
    with pytest.raises(RevertXError, match="Cycle detected"):
        topological_execution_order([c1, c2])

    # Missing parent detection
    orphan = _make_step("orphan", 1, "missing-parent")
    with pytest.raises(RevertXError, match="missing parent"):
        topological_execution_order([orphan])


async def test_engine_and_mcp_proxy_capture_before_and_after_snapshots(tmp_path: Path) -> None:
    """Verify full MCP -> RevertXEngine -> demo_store pipeline records OCC snapshots & DAG."""
    demo_db = tmp_path / "demo.db"
    await init_demo_db(demo_db)

    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger.db"))
    await ledger.init_schema()

    try:
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            tool_contracts=DEMO_TOOL_CONTRACTS,
            compensators=DEMO_COMPENSATORS,
        )
        upstream = create_demo_server(demo_db)
        proxy = create_mcp_proxy(upstream, run_id="run-e2e-1", engine=engine)

        async with Client(proxy) as client:
            await client.call_tool("get_order", {"order_id": 402})
            await client.call_tool(
                "update_order_status",
                {"order_id": 402, "new_status": "Cancelled"},
            )
            await client.call_tool("delete_orders", {"order_ids": [404, 405]})

        actions = await ledger.get_run_actions("run-e2e-1")
        assert len(actions) == 3
        assert [a.sequence_num for a in actions] == [1, 2, 3]
        assert actions[0].parent_step_id is None
        assert actions[1].parent_step_id == actions[0].step_id
        assert actions[2].parent_step_id == actions[1].step_id

        # Check Order #402 snapshot & OCC version progression
        update_step = actions[1]
        assert update_step.status == StepStatus.EXECUTED
        assert update_step.recovery_contract == RecoveryContract.COMPENSATABLE
        assert update_step.compensator_name == "update_order_status"
        assert update_step.version_before == 1
        assert update_step.version_after == 2
        assert update_step.before_state_json is not None
        assert update_step.after_state_json is not None
        assert json.loads(update_step.before_state_json)["status"] == "Shipped"
        assert json.loads(update_step.after_state_json)["status"] == "Cancelled"

        # Check delete_orders captured pre-state rows and post-state deletion cleanly
        delete_step = actions[2]
        assert delete_step.status == StepStatus.EXECUTED
        assert delete_step.recovery_contract == RecoveryContract.UNSUPPORTED
        assert delete_step.before_state_json is not None
        assert len(json.loads(delete_step.before_state_json)["orders"]) == 2
        assert delete_step.after_state_json is not None
        assert json.loads(delete_step.after_state_json)["orders"] == []
        assert len(await list_orders(demo_db)) == 3
    finally:
        await ledger.close()


class _FailingSnapshotProvider:
    async def capture(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        phase: Literal["before", "after"] = "before",
    ) -> SnapshotData:
        raise RuntimeError(f"snapshot backend offline during {phase} for {tool_name}")


async def test_engine_fails_closed_on_snapshot_failure_and_unclassified_tool(
    tmp_path: Path,
) -> None:
    """Verify engine blocks downstream mutation when snapshot fails or tool is unclassified."""
    demo_db = tmp_path / "demo_fail.db"
    await init_demo_db(demo_db)

    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger_fail.db"))
    await ledger.init_schema()

    try:
        # 1. Failing pre-state snapshot blocks mutation
        failing_engine = RevertXEngine(
            ledger,
            snapshot_provider=_FailingSnapshotProvider(),
            tool_contracts=DEMO_TOOL_CONTRACTS,
        )
        upstream = create_demo_server(demo_db)
        proxy = create_mcp_proxy(upstream, run_id="run-snap-fail", engine=failing_engine)

        async with Client(proxy) as client:
            with pytest.raises(ToolError, match="Failed pre-state snapshot"):
                await client.call_tool(
                    "update_order_status",
                    {"order_id": 402, "new_status": "Cancelled"},
                )

        # Order #402 must remain untouched ("Shipped", version 1)
        order_402 = await get_order(demo_db, 402)
        assert order_402.status == "Shipped"
        assert order_402.version == 1

        actions = await ledger.get_run_actions("run-snap-fail")
        assert len(actions) == 1
        assert actions[0].status == StepStatus.BLOCKED

        # 2. Unclassified tool fails closed with PolicyViolationError
        strict_engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            tool_contracts={},
        )
        executed = False

        async def _never_called(_name: str, _args: dict[str, Any]) -> str:
            nonlocal executed
            executed = True
            return "bad"

        with pytest.raises(PolicyViolationError, match="unclassified"):
            await strict_engine.execute_tool(
                run_id="run-unclassified",
                tool_name="update_order_status",
                arguments={"order_id": 402, "new_status": "Cancelled"},
                executor=_never_called,
            )
        assert executed is False
        blocked_actions = await ledger.get_run_actions("run-unclassified")
        assert blocked_actions[0].status == StepStatus.BLOCKED
        assert SnapshotCaptureError is not None
    finally:
        await ledger.close()
