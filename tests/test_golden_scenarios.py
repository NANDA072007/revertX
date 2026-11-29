"""Mandatory regression lock tests for Golden Scenarios A & B end-to-end."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DemoStoreSnapshotProvider, build_demo_compensators
from demo_store.tools import get_order, list_orders
from fastmcp import Client
from fastmcp.exceptions import ToolError
from sqlalchemy import select

from revertx.adapters.mcp_proxy import create_mcp_proxy
from revertx.core.approvals import TelegramApprovalGate
from revertx.core.engine import RevertXEngine
from revertx.core.ledger import ApprovalRequestRow, LedgerStore
from revertx.core.models import ApprovalDecision, RunStatus, StepStatus
from revertx.core.policy import load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def _make_telegram_mock(decision_action: str) -> tuple[httpx.MockTransport, list[str]]:
    sent_messages: list[str] = []
    state: dict[str, Any] = {"approval_id": None, "polled": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            sent_messages.append(body["text"])
            keyboard = body.get("reply_markup", {}).get("inline_keyboard", [[]])
            if keyboard and keyboard[0]:
                cb_data = keyboard[0][0]["callback_data"]
                state["approval_id"] = cb_data.split(":", 1)[1]
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

        if path.endswith("/getUpdates"):
            if state["polled"] or state["approval_id"] is None:
                return httpx.Response(200, json={"ok": True, "result": []})
            state["polled"] = True
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "result": [
                        {
                            "update_id": 5001,
                            "callback_query": {
                                "id": "cb-golden",
                                "from": {"id": 101, "username": "omnix_founder"},
                                "message": {"chat": {"id": "tg-chat"}},
                                "data": f"{decision_action}:{state['approval_id']}",
                            },
                        }
                    ],
                },
            )

        if path.endswith("/answerCallbackQuery"):
            return httpx.Response(200, json={"ok": True, "result": True})

        return httpx.Response(404, json={"ok": False})

    return httpx.MockTransport(handler), sent_messages


async def test_golden_scenario_a_refund_blocked_and_order_402_restored(tmp_path: Path) -> None:
    """Scenario A: Rejecting ₹15,000 refund blocks payout & restores Order #402 to Shipped."""
    demo_db = tmp_path / "scenario_a_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "scenario_a_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    transport, sent_messages = _make_telegram_mock("reject")

    try:
        async with httpx.AsyncClient(transport=transport) as http_client:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tg-token",
                chat_id="tg-chat",
                timeout_seconds=10,
                poll_interval_seconds=0.01,
                http_client=http_client,
                allowed_user_ids=["101"],
            )
            engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=gate,
                compensator_handlers=build_demo_compensators(demo_db),
            )
            proxy = create_mcp_proxy(
                create_demo_server(demo_db),
                run_id="run-scenario-a",
                engine=engine,
            )

            async with Client(proxy) as client:
                await client.call_tool(
                    "update_order_status",
                    {"order_id": 402, "new_status": "Cancelled"},
                )
                mid_order = await get_order(demo_db, 402)
                assert mid_order.status == "Cancelled"
                assert mid_order.version == 2

                with pytest.raises(ToolError, match="RevertX BLOCKED"):
                    await client.call_tool(
                        "issue_refund",
                        {"order_id": 402, "amount": 15000.0},
                    )

        # Verify payout never executed and Order #402 was deterministically restored to Shipped
        restored = await get_order(demo_db, 402)
        assert restored.status == "Shipped"
        assert restored.refunded_amount == 0.0
        assert restored.version == 3

        # Verify durable ledger audit trail & cryptographic approval binding
        run_rec = await ledger.get_run("run-scenario-a")
        assert run_rec is not None
        assert run_rec.status == RunStatus.ROLLED_BACK

        actions = await ledger.get_run_actions("run-scenario-a")
        assert len(actions) == 2
        assert actions[0].status == StepStatus.COMPENSATED
        assert actions[0].version_before == 1
        assert actions[0].version_after == 2
        assert actions[1].status == StepStatus.BLOCKED

        async with ledger.session_factory() as session:
            app_row = (
                await session.execute(
                    select(ApprovalRequestRow).where(
                        ApprovalRequestRow.step_id == actions[1].step_id
                    )
                )
            ).scalar_one()
            assert app_row.decision == ApprovalDecision.REJECTED.value
            assert app_row.used_at is not None
            assert len(app_row.action_hash) == 64

        rollbacks = await ledger.get_run_rollbacks("run-scenario-a")
        assert len(rollbacks) == 1
        assert rollbacks[0].outcome == "COMPENSATED"
        assert rollbacks[0].idempotency_key == f"run-scenario-a:{actions[0].step_id}:rollback"

        assert len(sent_messages) == 1
        assert "approval_required_above" in sent_messages[0]
        assert "exceeds verified order payment" in sent_messages[0]
    finally:
        await ledger.close()


async def test_golden_scenario_b_bulk_wipe_and_velocity_blocked_via_mcp(tmp_path: Path) -> None:
    """Scenario B: >5 row writes or >5 calls in 60s trip breaker before hitting demo_store."""
    demo_db = tmp_path / "scenario_b_demo.db"
    await init_demo_db(demo_db)

    async with aiosqlite.connect(demo_db) as conn:
        await conn.execute(
            "INSERT INTO orders "
            "(order_id, customer_name, amount, status, refunded_amount, version, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);",
            (406, "Neha Kapoor", 950.0, "Shipped", 0.0, 1, datetime.now(UTC).isoformat()),
        )
        await conn.commit()

    ledger = LedgerStore(_sqlite_url(tmp_path / "scenario_b_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    transport, sent_messages = _make_telegram_mock("reject")

    try:
        async with httpx.AsyncClient(transport=transport) as http_client:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tg-token",
                chat_id="tg-chat",
                timeout_seconds=10,
                poll_interval_seconds=0.01,
                http_client=http_client,
                allowed_user_ids=["101"],
            )
            engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=gate,
                compensator_handlers=build_demo_compensators(demo_db),
            )
            proxy = create_mcp_proxy(
                create_demo_server(demo_db),
                run_id="run-scenario-b",
                engine=engine,
            )

            async with Client(proxy) as client:
                # 1. Single bulk delete targeting 6 rows (> 5) blocked before hitting DB
                with pytest.raises(ToolError, match="RevertX BLOCKED"):
                    await client.call_tool(
                        "delete_orders",
                        {"order_ids": [401, 402, 403, 404, 405, 406]},
                    )
                assert len(await list_orders(demo_db)) == 6

                # 2. Rapid single-row updates: 5 allowed, 6th trips circuit breaker
                for i in range(5):
                    await client.call_tool(
                        "update_order_status",
                        {"order_id": 402, "new_status": f"Step-{i}"},
                    )

                with pytest.raises(ToolError, match="RevertX BLOCKED"):
                    await client.call_tool(
                        "update_order_status",
                        {"order_id": 402, "new_status": "Step-6"},
                    )

        assert (await get_order(demo_db, 402)).status == "Step-4"
        actions = await ledger.get_run_actions("run-scenario-b")
        assert actions[0].status == StepStatus.BLOCKED
        assert actions[-1].status == StepStatus.BLOCKED
        assert any("max_writes_per_window" in msg for msg in sent_messages)
    finally:
        await ledger.close()
