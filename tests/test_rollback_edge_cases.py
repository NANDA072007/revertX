"""Tests for Milestone 4 edge cases: OCC conflicts, crash recovery sweep, idempotency."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.snapshots import DemoStoreSnapshotProvider, build_demo_compensators
from demo_store.tools import get_order, issue_refund, update_order_status

from revertx.core.approvals import TelegramApprovalGate
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import RollbackError
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, RunStatus, SnapshotData, StepStatus
from revertx.core.policy import load_policy
from revertx.core.rollback import CompensatorHandler, RollbackEngine, _detect_occ_conflict


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def _reject_transport() -> httpx.MockTransport:
    state: dict[str, Any] = {"approval_id": None, "polled": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            cb = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            state["approval_id"] = cb.split(":", 1)[1]
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})
        if request.url.path.endswith("/getUpdates"):
            if state["polled"] or state["approval_id"] is None:
                return httpx.Response(200, json={"ok": True, "result": []})
            state["polled"] = True
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "result": [
                        {
                            "update_id": 1,
                            "callback_query": {
                                "id": "cb-1",
                                "from": {"id": 7, "username": "human"},
                                "message": {"chat": {"id": "chat"}},
                                "data": f"reject:{state['approval_id']}",
                            },
                        }
                    ],
                },
            )
        if request.url.path.endswith("/answerCallbackQuery"):
            return httpx.Response(200, json={"ok": True, "result": True})
        return httpx.Response(404, json={"ok": False})

    return httpx.MockTransport(handler)


async def test_occ_conflict_halts_rollback_without_overwriting_human_edit(tmp_path: Path) -> None:
    """Verify OCC stops rollback as ROLLBACK_CONFLICT if live record changed externally."""
    demo_db = tmp_path / "occ_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "occ_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        # 1. Agent updates Order #402 (Shipped v1 -> Cancelled v2)
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            compensator_handlers=build_demo_compensators(demo_db),
        )
        await engine.execute_tool(
            run_id="run-occ",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )

        # 2. External human edits Order #402 directly (Cancelled v2 -> OnHold v3)
        await update_order_status(demo_db, 402, "OnHold")
        assert (await get_order(demo_db, 402)).version == 3

        # 3. Trigger refund rejection -> rollback MUST detect version mismatch and halt
        async with httpx.AsyncClient(transport=_reject_transport()) as client:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tok",
                chat_id="chat",
                timeout_seconds=5,
                poll_interval_seconds=0.01,
                http_client=client,
                allowed_user_ids=["7"],
            )
            reject_engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=gate,
                compensator_handlers=build_demo_compensators(demo_db),
            )
            with pytest.raises(RollbackError, match="OCC version conflict"):
                await reject_engine.execute_tool(
                    run_id="run-occ",
                    tool_name="issue_refund",
                    arguments={"order_id": 402, "amount": 15000.0},
                    executor=lambda _n, a: issue_refund(
                        demo_db, int(a["order_id"]), float(a["amount"])
                    ),
                )

        # Human edit MUST NOT be overwritten
        live_order = await get_order(demo_db, 402)
        assert live_order.status == "OnHold"
        assert live_order.version == 3

        actions = await ledger.get_run_actions("run-occ")
        assert actions[0].status == StepStatus.ROLLBACK_CONFLICT
        run_rec = await ledger.get_run("run-occ")
        assert run_rec is not None and run_rec.status == RunStatus.FAILED
    finally:
        await ledger.close()


async def test_occ_hash_fallback_detects_drift_without_integer_version(tmp_path: Path) -> None:
    """Verify SHA-256 state_hash fallback detects external edits when version is None."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "hash_occ.db"))
    await ledger.init_schema()
    try:
        run = await ledger.create_run("rest-agent", run_id="run-hash")
        step = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="patch_customer",
            recovery_contract=RecoveryContract.COMPENSATABLE,
            arguments={"id": 1},
            before_snapshot=SnapshotData(state={"tier": "free"}, version=None),
        )
        step = await ledger.transition_step_status(
            step.step_id,
            StepStatus.EXECUTED,
            after_snapshot=SnapshotData(state={"tier": "pro"}, version=None),
        )
        conflict = _detect_occ_conflict(
            step, SnapshotData(state={"tier": "enterprise"}, version=None)
        )
        assert conflict is not None and "state-hash conflict" in conflict
    finally:
        await ledger.close()


async def test_startup_recovery_sweep_resumes_stranded_compensating_runs(tmp_path: Path) -> None:
    """Verify startup sweep recovers runs stranded in COMPENSATING before and after restore."""
    demo_db = tmp_path / "sweep_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "sweep_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        provider = DemoStoreSnapshotProvider(demo_db)
        engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            policy=policy,
            compensator_handlers=build_demo_compensators(demo_db),
        )

        # Case 1: Crashed mid-COMPENSATING BEFORE compensator ran (Order #402 still Cancelled v2)
        step1, _ = await engine.execute_tool(
            run_id="run-crash-before",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await ledger.transition_step_status(step1.step_id, StepStatus.COMPENSATING)
        await ledger.update_run_status("run-crash-before", RunStatus.COMPENSATING)

        # Case 2: Crashed mid-COMPENSATING AFTER compensator already restored Order #403
        step2, _ = await engine.execute_tool(
            run_id="run-crash-after",
            tool_name="update_order_status",
            arguments={"order_id": 403, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await update_order_status(demo_db, 403, "Processing")
        await ledger.transition_step_status(step2.step_id, StepStatus.COMPENSATING)
        await ledger.update_run_status("run-crash-after", RunStatus.COMPENSATING)

        # Simulate server restart calling startup sweep
        compensator_calls = 0
        base_handlers = build_demo_compensators(demo_db)

        async def _counting_comp(args: dict[str, Any], before_state: dict[str, Any]) -> None:
            nonlocal compensator_calls
            compensator_calls += 1
            await base_handlers["update_order_status"](args, before_state)

        rb_engine = RollbackEngine(
            ledger,
            snapshot_provider=provider,
            compensators={"update_order_status": _counting_comp},
            policy=policy,
        )
        reports = await rb_engine.recover_stranded_compensations()

        assert len(reports) == 2
        assert all(r.final_run_status == RunStatus.ROLLED_BACK for r in reports)
        assert compensator_calls == 1  # Only Case 1 needed compensator; Case 2 already restored!
        assert (await get_order(demo_db, 402)).status == "Shipped"
        assert (await get_order(demo_db, 403)).status == "Processing"
    finally:
        await ledger.close()


async def test_idempotent_double_rollback_verification_failure_and_manual_followup(
    tmp_path: Path,
) -> None:
    """Verify double rollback idempotency, verification failure, and irreversible flagging."""
    demo_db = tmp_path / "edge_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "edge_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    provider = DemoStoreSnapshotProvider(demo_db)

    try:
        call_count = 0
        base_handlers = build_demo_compensators(demo_db)

        async def _counted(args: dict[str, Any], before_state: dict[str, Any]) -> None:
            nonlocal call_count
            call_count += 1
            await base_handlers["update_order_status"](args, before_state)

        handlers: dict[str, CompensatorHandler] = {"update_order_status": _counted}
        engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            policy=policy,
            compensator_handlers=handlers,
        )
        # 1. Mixed run: COMPENSATABLE Order #403 update + IRREVERSIBLE executed refund ₹200 on #404
        await engine.execute_tool(
            run_id="run-irreversible",
            tool_name="update_order_status",
            arguments={"order_id": 403, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await engine.execute_tool(
            run_id="run-irreversible",
            tool_name="issue_refund",
            arguments={"order_id": 404, "amount": 200.0},
            executor=lambda _n, a: issue_refund(demo_db, int(a["order_id"]), float(a["amount"])),
        )

        report1 = await engine.rollback_run("run-irreversible")
        assert len(report1.compensated_steps) == 1
        assert len(report1.manual_followup_steps) == 1
        assert report1.final_run_status == RunStatus.FAILED
        assert (await get_order(demo_db, 403)).status == "Processing"
        assert call_count == 1

        # Rollback again -> idempotent skip on compensated step (compensator NOT called twice)
        await ledger.transition_step_status(
            report1.compensated_steps[0], StepStatus.COMPENSATION_PENDING
        )
        report2 = await engine.rollback_run("run-irreversible")
        assert report2.skipped_idempotent_steps == report1.compensated_steps
        assert call_count == 1

        # 2. Broken no-op compensator fails post-compensation verification -> RollbackError
        async def _noop_comp(_args: dict[str, Any], _before: dict[str, Any]) -> None:
            return None

        bad_engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            policy=policy,
            compensator_handlers={"update_order_status": _noop_comp},
        )
        await bad_engine.execute_tool(
            run_id="run-bad-verify",
            tool_name="update_order_status",
            arguments={"order_id": 405, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        with pytest.raises(RollbackError, match="verification failed"):
            await bad_engine.rollback_run("run-bad-verify")

        bad_actions = await ledger.get_run_actions("run-bad-verify")
        assert bad_actions[0].status == StepStatus.COMPENSATION_FAILED
    finally:
        await ledger.close()
