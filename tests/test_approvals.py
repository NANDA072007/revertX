"""Tests for Milestone 3: cryptographically bound single-use Telegram approvals."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.snapshots import DemoStoreSnapshotProvider
from demo_store.tools import get_order, issue_refund

from revertx.core.approvals import (
    TelegramApprovalGate,
    _format_approval_message,
    compute_action_hash,
    create_approval_request,
    resolve_approval_atomic,
)
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import ApprovalTimeoutError, PolicyViolationError
from revertx.core.ledger import LedgerStore
from revertx.core.models import ApprovalDecision, RecoveryContract, RunStatus, StepStatus
from revertx.core.policy import load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def test_compute_action_hash_is_canonical_and_sensitive() -> None:
    """Verify action_hash ignores key order yet changes on any argument or resource change."""
    h1 = compute_action_hash("issue_refund", {"order_id": 402, "amount": 15000}, "order:402")
    h2 = compute_action_hash("issue_refund", {"amount": 15000, "order_id": 402}, "order:402")
    h3 = compute_action_hash("issue_refund", {"order_id": 402, "amount": 1500}, "order:402")
    h4 = compute_action_hash("issue_refund", {"order_id": 402, "amount": 15000}, "order:403")

    assert h1 == h2
    assert len(h1) == 64
    assert h1 != h3
    assert h1 != h4


async def test_atomic_approval_single_use_tamper_and_expiry_guards(tmp_path: Path) -> None:
    """Verify atomic single-use consumption, action_hash binding, and hard expiry."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "approvals_atomic.db"))
    await ledger.init_schema()

    try:
        run = await ledger.create_run("ops-agent", run_id="run-atomic")
        step = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="issue_refund",
            recovery_contract=RecoveryContract.IRREVERSIBLE,
            arguments={"order_id": 402, "amount": 1200},
            status=StepStatus.PENDING_APPROVAL,
        )
        req = await create_approval_request(
            ledger,
            step_id=step.step_id,
            tool_name="issue_refund",
            arguments={"order_id": 402, "amount": 1200},
            target_resource="order:402",
            timeout_seconds=120,
        )

        # 1. Tampered arguments produce wrong action_hash -> rejected fail-closed without consuming
        tampered_hash = compute_action_hash(
            "issue_refund", {"order_id": 402, "amount": 15000}, "order:402"
        )
        with pytest.raises(PolicyViolationError, match="action_hash mismatch"):
            await resolve_approval_atomic(
                ledger,
                req.approval_id,
                decision=ApprovalDecision.APPROVED,
                expected_action_hash=tampered_hash,
                decided_by="attacker",
            )

        # 2. Valid hash succeeds and marks single-use consumed
        approved = await resolve_approval_atomic(
            ledger,
            req.approval_id,
            decision=ApprovalDecision.APPROVED,
            expected_action_hash=req.action_hash,
            decided_by="founder",
        )
        assert approved.decision == ApprovalDecision.APPROVED
        assert approved.used_at is not None

        # 3. Replay / duplicate click fails closed
        with pytest.raises(PolicyViolationError, match="already resolved/consumed"):
            await resolve_approval_atomic(
                ledger,
                req.approval_id,
                decision=ApprovalDecision.APPROVED,
                expected_action_hash=req.action_hash,
                decided_by="founder",
            )

        # 4. Expired approval fails closed and transitions to EXPIRED
        step2 = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="issue_refund",
            recovery_contract=RecoveryContract.IRREVERSIBLE,
            arguments={"order_id": 403, "amount": 1200},
            status=StepStatus.PENDING_APPROVAL,
        )
        req2 = await create_approval_request(
            ledger,
            step_id=step2.step_id,
            tool_name="issue_refund",
            arguments={"order_id": 403, "amount": 1200},
            target_resource="order:403",
            timeout_seconds=10,
        )
        with pytest.raises(ApprovalTimeoutError, match="expired"):
            await resolve_approval_atomic(
                ledger,
                req2.approval_id,
                decision=ApprovalDecision.APPROVED,
                expected_action_hash=req2.action_hash,
                now=datetime.now(UTC) + timedelta(seconds=30),
            )
    finally:
        await ledger.close()


def _make_telegram_transport(action_choice: str | None) -> tuple[httpx.MockTransport, list[str]]:
    """Build an httpx MockTransport simulating Telegram sendMessage/getUpdates/answerCallback."""
    sent_messages: list[str] = []
    state = {"approval_id": None, "polled": False}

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
            if action_choice is None or state["polled"] or state["approval_id"] is None:
                return httpx.Response(200, json={"ok": True, "result": []})
            state["polled"] = True
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "result": [
                        {
                            "update_id": 1001,
                            "callback_query": {
                                "id": "cb-99",
                                "from": {"id": 42, "username": "omnix_founder"},
                                "message": {"chat": {"id": "12345"}},
                                "data": f"{action_choice}:{state['approval_id']}",
                            },
                        }
                    ],
                },
            )

        if path.endswith("/answerCallbackQuery"):
            return httpx.Response(200, json={"ok": True, "result": True})

        return httpx.Response(404, json={"ok": False})

    return httpx.MockTransport(handler), sent_messages


async def test_telegram_gate_approve_reject_and_timeout_flows(tmp_path: Path) -> None:
    """Verify Telegram gate approve executes, reject blocks, and missing creds/timeout fail."""
    demo_db = tmp_path / "demo_tg.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "ledger_tg.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        async def _refund_exec(_name: str, args: dict[str, Any]) -> Any:
            return await issue_refund(demo_db, int(args["order_id"]), float(args["amount"]))

        # 1. Missing Telegram credentials fail closed without executing tool
        no_cred_gate = TelegramApprovalGate(ledger, bot_token=None, chat_id=None)
        no_cred_engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            approval_gate=no_cred_gate,
        )
        with pytest.raises(ApprovalTimeoutError, match="not configured"):
            await no_cred_engine.execute_tool(
                run_id="run-nocreds",
                tool_name="issue_refund",
                arguments={"order_id": 402, "amount": 1200.0},
                executor=_refund_exec,
            )
        assert (await get_order(demo_db, 402)).refunded_amount == 0.0

        # 2. Valid Telegram Approve on ₹1,200 refund (>1000 threshold, <=1500 paid) executes
        approve_transport, sent_approve = _make_telegram_transport("approve")
        async with httpx.AsyncClient(transport=approve_transport) as client:
            approve_gate = TelegramApprovalGate(
                ledger,
                bot_token="test-token",
                chat_id="12345",
                timeout_seconds=5,
                poll_interval_seconds=0.01,
                http_client=client,
                allowed_user_ids=["42"],
            )
            approve_engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=approve_gate,
            )
            step, _ = await approve_engine.execute_tool(
                run_id="run-tg-approve",
                tool_name="issue_refund",
                arguments={"order_id": 402, "amount": 1200.0},
                executor=_refund_exec,
            )
            assert step.status == StepStatus.EXECUTED
            assert (await get_order(demo_db, 402)).refunded_amount == 1200.0
            assert len(sent_approve) == 1
            assert "Action Hash:" in sent_approve[0]

        # 3. Telegram Reject on ₹15,000 refund blocks payout permanently
        reject_transport, sent_reject = _make_telegram_transport("reject")
        async with httpx.AsyncClient(transport=reject_transport) as client:
            reject_gate = TelegramApprovalGate(
                ledger,
                bot_token="test-token",
                chat_id="12345",
                timeout_seconds=5,
                poll_interval_seconds=0.01,
                http_client=client,
                allowed_user_ids=["42"],
            )
            reject_engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=reject_gate,
            )
            with pytest.raises(ApprovalTimeoutError, match="rejected"):
                await reject_engine.execute_tool(
                    run_id="run-tg-reject",
                    tool_name="issue_refund",
                    arguments={"order_id": 403, "amount": 15000.0},
                    executor=_refund_exec,
                )
            assert (await get_order(demo_db, 403)).refunded_amount == 0.0
            run_rec = await ledger.get_run("run-tg-reject")
            assert run_rec is not None and run_rec.status == RunStatus.FAILED
            assert "exceeds verified order payment" in sent_reject[0]

        # 4. Timeout fails closed without executing tool
        timeout_transport, _ = _make_telegram_transport(None)
        async with httpx.AsyncClient(transport=timeout_transport) as client:
            timeout_gate = TelegramApprovalGate(
                ledger,
                bot_token="test-token",
                chat_id="12345",
                timeout_seconds=0,
                poll_interval_seconds=0.01,
                http_client=client,
                allowed_user_ids=["42"],
            )
            timeout_engine = RevertXEngine(
                ledger,
                snapshot_provider=DemoStoreSnapshotProvider(demo_db),
                policy=policy,
                approval_gate=timeout_gate,
            )
            with pytest.raises(ApprovalTimeoutError, match="timed out"):
                await timeout_engine.execute_tool(
                    run_id="run-tg-timeout",
                    tool_name="issue_refund",
                    arguments={"order_id": 403, "amount": 1500.0},
                    executor=_refund_exec,
                )
            assert (await get_order(demo_db, 403)).refunded_amount == 0.0
    finally:
        await ledger.close()


async def test_telegram_html_card_escaping_redaction_and_edit_message(tmp_path: Path) -> None:
    """Verify Telegram HTML formatting escapes untrusted input, redacts secrets, and edits UI."""
    formatted = _format_approval_message(
        run_id="134253dc-0eea-432f-b1b9-a9402179d439",
        step_id="08859b28-e92d-42bb-96f8-cd134334387e",
        tool_name="issue_refund",
        arguments={"order_id": 402, "note": "<script>alert(1)</script>", "api_key": "secret-123"},
        target_resource="order:402",
        action_hash="abcdef1234567890" * 4,
        expires_at=datetime.now(UTC) + timedelta(seconds=120),
        timeout_seconds=120,
        reasons=["Amount > 1000 & exceeds order"],
        before_state={
            "order_id": 402,
            "status": "Cancelled",
            "amount": 1500.0,
            "updated_at": "2026-11-29T03:05:02Z",
        },
    )
    assert "<b>RevertX — Approval Required</b>" in formatted
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in formatted
    assert "secret-123" not in formatted
    assert "[REDACTED]" in formatted
    assert "updated_at" not in formatted
    assert "134253dc" in formatted and "134253dc-0eea" not in formatted

    edited_texts: list[str] = []
    state: dict[str, Any] = {"approval_id": None, "polled": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            assert body["parse_mode"] == "HTML"
            cb = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            state["approval_id"] = cb.split(":", 1)[1]
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 77}})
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
                            "update_id": 1,
                            "callback_query": {
                                "id": "cb-edit",
                                "from": {"id": 9, "username": "omnix"},
                                "message": {"chat": {"id": "chat"}},
                                "data": f"approve:{state['approval_id']}",
                            },
                        }
                    ],
                },
            )
        if path.endswith("/answerCallbackQuery"):
            return httpx.Response(200, json={"ok": True, "result": True})
        if path.endswith("/editMessageText"):
            body = json.loads(request.content.decode("utf-8"))
            assert body["message_id"] == 77
            assert body["parse_mode"] == "HTML"
            edited_texts.append(body["text"])
            return httpx.Response(200, json={"ok": True, "result": True})
        return httpx.Response(404, json={"ok": False})

    ledger = LedgerStore(_sqlite_url(tmp_path / "edit_tg.db"))
    await ledger.init_schema()
    try:
        run = await ledger.create_run("ops", run_id="run-edit-tg")
        step = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="issue_refund",
            recovery_contract=RecoveryContract.IRREVERSIBLE,
            arguments={"order_id": 402, "amount": 1200},
            status=StepStatus.PENDING_APPROVAL,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tok",
                chat_id="chat",
                timeout_seconds=5,
                poll_interval_seconds=0.01,
                http_client=client,
                allowed_user_ids=["9"],
            )
            await gate.request_and_wait(
                run_id=run.run_id,
                step_id=step.step_id,
                tool_name="issue_refund",
                arguments={"order_id": 402, "amount": 1200},
                target_resource="order:402",
                reasons=["Amount > 1000"],
                before_state={"order_id": 402, "status": "Shipped", "amount": 1500.0},
            )
        assert len(edited_texts) == 1
        assert "✅ <b>APPROVED</b>" in edited_texts[0]
    finally:
        await ledger.close()
