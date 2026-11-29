"""Tests for Milestone 3: deterministic policy engine, 4-state contracts, and circuit breaker."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
import pytest
from demo_store.db import init_demo_db
from demo_store.snapshots import DemoStoreSnapshotProvider
from demo_store.tools import (
    delete_orders,
    get_order,
    issue_refund,
    list_orders,
    update_order_status,
)

from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import PolicyViolationError
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, SnapshotData, StepStatus
from revertx.core.policy import evaluate_policy, load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def test_load_default_policy_yaml_contracts() -> None:
    """Verify policies/policy.yaml loads with 4-state contracts and preconditions."""
    policy = load_policy(Path("policies/policy.yaml"))
    assert policy.fail_closed is True
    assert policy.tools["get_order"].recovery_contract == RecoveryContract.READ_ONLY
    assert policy.tools["update_order_status"].recovery_contract == RecoveryContract.COMPENSATABLE
    assert policy.tools["update_order_status"].verification.required is True
    assert policy.tools["issue_refund"].recovery_contract == RecoveryContract.IRREVERSIBLE
    assert policy.tools["issue_refund"].approval_required_above == 1000.0
    assert policy.tools["issue_refund"].preconditions.require_verified_order is True
    assert policy.tools["issue_refund"].preconditions.require_payment_record is True
    assert policy.tools["delete_orders"].recovery_contract == RecoveryContract.UNSUPPORTED


@pytest.mark.parametrize(
    "yaml_content",
    [
        "fail_closed: false\ntools: {}\n",
        "version: 1\ntools:\n  bad_tool:\n    recovery_contract: compensatable\n",
        "version: 1\nunknown_field: 123\ntools: {}\n",
        ":::invalid yaml:::[",
    ],
)
def test_load_policy_fails_closed_on_invalid_yaml_or_schema(
    tmp_path: Path,
    yaml_content: str,
) -> None:
    """Verify missing, malformed, or fail-open policy files raise PolicyViolationError."""
    missing = tmp_path / "missing.yaml"
    with pytest.raises(PolicyViolationError, match="not found"):
        load_policy(missing)

    bad_file = tmp_path / "bad_policy.yaml"
    bad_file.write_text(yaml_content, encoding="utf-8")
    with pytest.raises(PolicyViolationError):
        load_policy(bad_file)


def test_evaluate_policy_preconditions_and_thresholds() -> None:
    """Verify deterministic business-record checks and approval thresholds."""
    policy = load_policy(Path("policies/policy.yaml"))
    verified_snap = SnapshotData(
        target_resource="order:402",
        state={"order_id": 402, "status": "Shipped", "amount": 1500.0, "refunded_amount": 0.0},
        version=1,
        affected_rows=1,
    )

    # Low-value valid refund (<= 1000 and <= 1500 order payment) auto-allows
    low_decision = evaluate_policy(
        policy, "issue_refund", {"order_id": 402, "amount": 500}, verified_snap
    )
    assert low_decision.requires_approval is False

    # Scenario A: 15,000 refund exceeds approval_required_above (1000) & order payment (1500)
    high_decision = evaluate_policy(
        policy, "issue_refund", {"order_id": 402, "amount": 15000}, verified_snap
    )
    assert high_decision.requires_approval is True
    assert any("approval_required_above" in r for r in high_decision.reasons)
    assert any("exceeds verified order payment" in r for r in high_decision.reasons)

    # Unpaid order fails business-record precondition immediately
    unpaid_snap = SnapshotData(
        target_resource="order:499",
        state={"order_id": 499, "status": "Pending", "amount": 0.0},
        version=1,
        affected_rows=1,
    )
    with pytest.raises(PolicyViolationError, match="positive payment record required"):
        evaluate_policy(policy, "issue_refund", {"order_id": 499, "amount": 100}, unpaid_snap)

    # Unclassified tool fails closed
    with pytest.raises(PolicyViolationError, match="unclassified"):
        evaluate_policy(policy, "drop_database", {}, verified_snap)


async def test_circuit_breaker_blocks_six_rapid_writes_and_alerts(tmp_path: Path) -> None:
    """Verify sliding-window max_writes_per_window=5 blocks the 6th write before DB execution."""
    demo_db = tmp_path / "demo_velocity.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger_velocity.db"))
    await ledger.init_schema()

    alerts: list[str] = []

    class _AlertHookGate:
        async def request_and_wait(self, **_kwargs: Any) -> Any:
            raise AssertionError("Should not request approval for update_order_status.")

        async def send_alert(self, message: str) -> None:
            alerts.append(message)

    try:
        policy = load_policy(Path("policies/policy.yaml"))
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            approval_gate=_AlertHookGate(),
        )

        async def _exec(name: str, args: dict[str, Any]) -> Any:
            assert name == "update_order_status"
            return await update_order_status(
                demo_db, int(args["order_id"]), str(args["new_status"])
            )

        for i in range(5):
            await engine.execute_tool(
                run_id="run-velocity",
                tool_name="update_order_status",
                arguments={"order_id": 402, "new_status": f"State-{i}"},
                executor=_exec,
            )

        with pytest.raises(PolicyViolationError, match="max_writes_per_window"):
            await engine.execute_tool(
                run_id="run-velocity",
                tool_name="update_order_status",
                arguments={"order_id": 402, "new_status": "State-6"},
                executor=_exec,
            )

        order_402 = await get_order(demo_db, 402)
        assert order_402.status == "State-4"
        assert order_402.version == 6
        assert len(alerts) == 1
        assert "max_writes_per_window" in alerts[0]

        actions = await ledger.get_run_actions("run-velocity")
        assert actions[-1].status == StepStatus.BLOCKED
    finally:
        await ledger.close()


async def test_circuit_breaker_blocks_bulk_delete_over_five_rows(tmp_path: Path) -> None:
    """Verify Scenario B: bulk delete targeting 6 rows trips BEFORE touching demo_store."""
    demo_db = tmp_path / "demo_bulk.db"
    await init_demo_db(demo_db)

    # Seed a 6th order so a single bulk call targets 6 rows (> max_rows_per_call=5 & window=5)
    async with aiosqlite.connect(demo_db) as conn:
        await conn.execute(
            "INSERT INTO orders "
            "(order_id, customer_name, amount, status, refunded_amount, version, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);",
            (406, "Neha Kapoor", 950.0, "Shipped", 0.0, 1, datetime.now(UTC).isoformat()),
        )
        await conn.commit()

    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger_bulk.db"))
    await ledger.init_schema()

    try:
        policy = load_policy(Path("policies/policy.yaml"))
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
        )

        called = False

        async def _exec(name: str, args: dict[str, Any]) -> Any:
            nonlocal called
            called = True
            return await delete_orders(demo_db, list(args["order_ids"]))

        with pytest.raises(PolicyViolationError, match="max_rows_per_call"):
            await engine.execute_tool(
                run_id="run-bulk",
                tool_name="delete_orders",
                arguments={"order_ids": [401, 402, 403, 404, 405, 406]},
                executor=_exec,
            )

        assert called is False
        assert len(await list_orders(demo_db)) == 6
        actions = await ledger.get_run_actions("run-bulk")
        assert actions[0].status == StepStatus.BLOCKED
    finally:
        await ledger.close()


async def test_circuit_breaker_blocks_refund_smurfing_over_window_amount(tmp_path: Path) -> None:
    """Verify cumulative sliding-window amount cap blocks split small refunds."""
    demo_db = tmp_path / "demo_smurf.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger_smurf.db"))
    await ledger.init_schema()

    try:
        policy = load_policy(Path("policies/policy.yaml"))
        # Configure generous write count (10) to isolate the 5000.0 cumulative amount cap
        policy.blast_radius.max_writes_per_window = 10
        policy.blast_radius.max_rows_per_window = 10
        policy.blast_radius.max_amount_per_run = None
        policy.tools["issue_refund"].preconditions.allow_refund_exceeding_order_amount = True

        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
        )

        async def _exec(_name: str, args: dict[str, Any]) -> Any:
            return await issue_refund(demo_db, int(args["order_id"]), float(args["amount"]))

        # Five ₹950 refunds = ₹4,750 total (each <= 1000 approval threshold)
        for _ in range(5):
            await engine.execute_tool(
                run_id="run-smurf",
                tool_name="issue_refund",
                arguments={"order_id": 403, "amount": 950.0},
                executor=_exec,
            )

        # Sixth ₹950 refund pushes window total to ₹5,700 > ₹5,000 -> trips circuit breaker
        with pytest.raises(PolicyViolationError, match="max_amount_per_window"):
            await engine.execute_tool(
                run_id="run-smurf",
                tool_name="issue_refund",
                arguments={"order_id": 403, "amount": 950.0},
                executor=_exec,
            )

        order_403 = await get_order(demo_db, 403)
        assert order_403.refunded_amount == 4750.0
    finally:
        await ledger.close()
