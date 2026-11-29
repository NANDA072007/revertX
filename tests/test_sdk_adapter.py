"""Tests for Milestone 5 Python @protect SDK adapter and CLI utilities."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.tools import get_order, issue_refund, update_order_status

from revertx import RevertXClient, cli, protect
from revertx.core.approvals import TelegramApprovalGate
from revertx.core.exceptions import ApprovalTimeoutError
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, RunStatus, SnapshotData, StepStatus
from revertx.core.policy import load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def test_sdk_adapter_under_250_lines() -> None:
    """Verify sdk.py stays thin (< 250 lines per rules.md Rule 7)."""
    line_count = len(
        Path("src/revertx/adapters/sdk.py").read_text(encoding="utf-8").splitlines()
    )
    assert line_count < 250


async def test_sdk_protect_happy_path_and_parent_child_dag(tmp_path: Path) -> None:
    """Verify @protect inside client.session() records snapshots and DAG lineage."""
    demo_db = tmp_path / "sdk_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "sdk_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        client = RevertXClient(ledger, policy=policy)

        async def _snap_order(
            args: dict[str, Any], _phase: Literal["before", "after"]
        ) -> SnapshotData:
            order = await get_order(demo_db, int(args["order_id"]))
            return SnapshotData(
                target_resource=f"order:{order.order_id}",
                state=order.model_dump(),
                version=order.version,
                affected_rows=1,
            )

        async def _comp_status(_args: dict[str, Any], before_state: dict[str, Any]) -> None:
            await update_order_status(
                demo_db, int(before_state["order_id"]), str(before_state["status"])
            )

        @protect(
            client,
            tool_name="get_order",
            recovery_contract=RecoveryContract.READ_ONLY,
        )
        async def safe_get(order_id: int) -> str:
            return (await get_order(demo_db, order_id)).status

        @client.protect(
            tool_name="update_order_status",
            recovery_contract=RecoveryContract.COMPENSATABLE,
            snapshot_fn=_snap_order,
            compensator_fn=_comp_status,
        )
        async def safe_update(order_id: int, new_status: str) -> str:
            return (await update_order_status(demo_db, order_id, new_status)).new_status

        async with client.session("sdk-agent", run_id="run-sdk-happy") as run_id:
            status_before = await safe_get(402)
            status_after = await safe_update(402, "Cancelled")
            assert status_before == "Shipped"
            assert status_after == "Cancelled"

        actions = await ledger.get_run_actions(run_id)
        assert len(actions) == 2
        assert actions[1].parent_step_id == actions[0].step_id
        assert actions[1].version_before == 1
        assert actions[1].version_after == 2

        report = await client.rollback(run_id)
        assert report.final_run_status == RunStatus.ROLLED_BACK
        assert (await get_order(demo_db, 402)).status == "Shipped"
    finally:
        await ledger.close()


async def test_sdk_protect_blocks_and_rolls_back_on_telegram_rejection(tmp_path: Path) -> None:
    """Verify @protect enforces policy gate + Telegram rejection + automatic rollback."""
    demo_db = tmp_path / "sdk_reject_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "sdk_reject_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    state: dict[str, Any] = {"approval_id": None, "polled": False}

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            cb = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            state["approval_id"] = cb.split(":", 1)[1]
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 12}})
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
                                "id": "cb-sdk",
                                "from": {"id": 1, "username": "founder"},
                                "message": {"chat": {"id": "chat"}},
                                "data": f"reject:{state['approval_id']}",
                            },
                        }
                    ],
                },
            )
        return httpx.Response(200, json={"ok": True, "result": True})

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(tg_handler)) as http_client:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tok",
                chat_id="chat",
                timeout_seconds=5,
                poll_interval_seconds=0.01,
                http_client=http_client,
                allowed_user_ids=["1"],
            )
            client = RevertXClient(ledger, policy=policy, approval_gate=gate)

            async def _snap(
                args: dict[str, Any], _phase: Literal["before", "after"]
            ) -> SnapshotData:
                order = await get_order(demo_db, int(args["order_id"]))
                return SnapshotData(
                    target_resource=f"order:{order.order_id}",
                    state=order.model_dump(),
                    version=order.version,
                    affected_rows=1,
                )

            async def _comp(_args: dict[str, Any], before_state: dict[str, Any]) -> None:
                await update_order_status(
                    demo_db, int(before_state["order_id"]), str(before_state["status"])
                )

            @client.protect(
                tool_name="update_order_status",
                recovery_contract=RecoveryContract.COMPENSATABLE,
                snapshot_fn=_snap,
                compensator_fn=_comp,
            )
            async def set_status(order_id: int, new_status: str) -> str:
                return (await update_order_status(demo_db, order_id, new_status)).new_status

            @client.protect(
                tool_name="issue_refund",
                recovery_contract=RecoveryContract.IRREVERSIBLE,
                snapshot_fn=_snap,
            )
            async def refund(order_id: int, amount: float) -> float:
                return (await issue_refund(demo_db, order_id, amount)).total_refunded

            async with client.session("sdk-refund-agent", run_id="run-sdk-reject"):
                await set_status(402, "Cancelled")
                with pytest.raises(ApprovalTimeoutError, match="rejected"):
                    await refund(402, 15000.0)

        order_402 = await get_order(demo_db, 402)
        assert order_402.status == "Shipped"
        assert order_402.refunded_amount == 0.0
        actions = await ledger.get_run_actions("run-sdk-reject")
        assert actions[0].status == StepStatus.COMPENSATED
        assert actions[1].status == StepStatus.BLOCKED
    finally:
        await ledger.close()


def test_cli_check_policy_happy_and_failure_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify revertx check-policy passes on valid YAML and exits 1 on invalid YAML."""
    with pytest.raises(SystemExit) as ok_exc:
        cli.main(["check-policy", "--path", "policies/policy.yaml"])
    assert ok_exc.value.code == 0
    out = capsys.readouterr().out
    assert "Policy OK" in out
    assert "update_order_status: compensatable" in out

    bad_policy = tmp_path / "bad.yaml"
    bad_policy.write_text("fail_closed: false\ntools: {}\n", encoding="utf-8")
    with pytest.raises(SystemExit) as err_exc:
        cli.main(["check-policy", "--path", str(bad_policy)])
    assert err_exc.value.code == 1
