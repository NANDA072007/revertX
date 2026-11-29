"""Regression tests for Batch 1 Security & Concurrency Blockers."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DemoStoreSnapshotProvider, build_demo_compensators
from demo_store.tools import get_order, issue_refund, update_order_status

from revertx.adapters.http_gateway import create_http_gateway_app
from revertx.adapters.mcp_proxy import create_mcp_http_app, create_mcp_proxy
from revertx.core.approvals import (
    TelegramApprovalGate,
    create_approval_request,
    process_telegram_webhook_update,
)
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import ApprovalTimeoutError, PolicyViolationError
from revertx.core.http_proxy import (
    DEFAULT_DEMO_HTTP_ROUTES,
    PinnedIPNetworkBackend,
)
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, SnapshotData, StepStatus
from revertx.core.policy import load_policy
from revertx.core.security import (
    REDACTED_VALUE,
    validate_http_bind_host,
    validate_outbound_url,
)
from revertx.dashboard.app import create_dashboard_app


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


# 1. Atomic Budget Reservation & Sequence Lock
async def test_concurrent_five_refunds_enforce_max_amount_per_run_atomically(
    tmp_path: Path,
) -> None:
    """5 simultaneous ₹1,000 refunds against 2500.0 cap allow at most 2 with 0 seq collisions."""
    demo_db = tmp_path / "race_budget_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "race_budget_ledger.db"))
    await ledger.init_schema()

    policy = load_policy(Path("policies/policy.yaml"))
    policy.blast_radius.max_writes_per_window = 10
    policy.blast_radius.max_rows_per_window = 10
    policy.blast_radius.max_amount_per_window = 50000.0
    policy.blast_radius.max_amount_per_run = 2500.0
    policy.tools["issue_refund"].preconditions.allow_refund_exceeding_order_amount = True

    try:
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
        )

        async def _attempt_refund(idx: int) -> str:
            try:
                await engine.execute_tool(
                    run_id="run-atomic-budget",
                    tool_name="issue_refund",
                    arguments={"order_id": 403, "amount": 1000.0},
                    executor=lambda _n, a: issue_refund(
                        demo_db, int(a["order_id"]), float(a["amount"])
                    ),
                    step_id=f"step-budget-{idx}",
                )
                return "EXECUTED"
            except PolicyViolationError as exc:
                assert "max_amount_per_run" in str(exc)
                return "BLOCKED"

        outcomes = await asyncio.gather(*[_attempt_refund(i) for i in range(5)])
        assert outcomes.count("EXECUTED") == 2
        assert outcomes.count("BLOCKED") == 3
        assert (await get_order(demo_db, 403)).refunded_amount == 2000.0

        actions = await ledger.get_run_actions("run-atomic-budget")
        assert len(actions) == 5
        assert [a.sequence_num for a in actions] == [1, 2, 3, 4, 5]
        assert sum(1 for a in actions if a.status == StepStatus.EXECUTED) == 2
        assert sum(1 for a in actions if a.status == StepStatus.BLOCKED) == 3
    finally:
        await ledger.close()


# 2. SSRF DNS Resolution, IPv6 Unwrapping & IP Pinning
@pytest.mark.parametrize(
    "resolved_ip",
    ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::1"],
)
def test_validate_outbound_url_resolves_dns_and_blocks_private_targets(
    monkeypatch: pytest.MonkeyPatch,
    resolved_ip: str,
) -> None:
    """Mocked DNS resolving evil.example.com to loopback/metadata/IPv6-mapped fails closed."""

    def _fake_getaddrinfo(
        host: str, port: int, **_kwargs: Any
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[Any, ...]]]:
        assert host == "evil.example.com"
        family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
        sockaddr: tuple[Any, ...] = (
            (resolved_ip, port, 0, 0) if family == socket.AF_INET6 else (resolved_ip, port)
        )
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(PolicyViolationError, match="SSRF"):
        validate_outbound_url("https://evil.example.com/webhook", allow_private=False)


async def test_pinned_ip_network_backend_pins_validated_public_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PinnedIPNetworkBackend connects directly to validated public IP, blocking rebinding."""

    def _public_getaddrinfo(
        host: str, port: int, **_kwargs: Any
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[Any, ...]]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _public_getaddrinfo)
    backend = PinnedIPNetworkBackend(allow_private=False)
    mock_connect = AsyncMock(return_value=object())
    monkeypatch.setattr(backend._inner, "connect_tcp", mock_connect)

    await backend.connect_tcp("api.example.com", 443, timeout=5.0)
    mock_connect.assert_awaited_once()
    assert mock_connect.await_args.args[0] == "93.184.216.34"
    assert mock_connect.await_args.args[1] == 443


async def test_http_gateway_get_blocks_ssrf_query_and_redirect_location(
    tmp_path: Path,
) -> None:
    """HTTP gateway GET runs validate_tool_arguments on query and blocks private redirects."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "gw_ssrf_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect-ssrf":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})
        return httpx.Response(200, json={"ok": True})

    try:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(upstream_handler),
            base_url="http://93.184.216.34",
        ) as up_cli:
            engine = RevertXEngine(ledger, policy=policy)
            app = create_http_gateway_app(
                ledger=ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                api_token="gw-tok",
                allowed_ips=["127.0.0.1", "testclient"],
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": "Bearer gw-tok"},
            ) as gw:
                q_resp = await gw.get("/orders", params={"callback": "http://127.0.0.1:8080/admin"})
                assert q_resp.status_code == 403

                redir_resp = await gw.get("/redirect-ssrf")
                assert redir_resp.status_code == 403
    finally:
        await ledger.close()


# 3. Two-Tier Recursive Secret & PII Redaction
async def test_two_tier_recursive_secret_and_pii_redaction_preserves_rollback(
    tmp_path: Path,
) -> None:
    """Secrets are redacted everywhere; PII redacted in Telegram/dashboard, preserved for undo."""
    demo_db = tmp_path / "redact_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "redact_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    captured_tg_messages: list[str] = []

    class _PiiProvider:
        def __init__(self) -> None:
            self._inner = DemoStoreSnapshotProvider(demo_db)

        async def capture(
            self, tool_name: str, arguments: dict[str, Any], *, phase: Any = "before"
        ) -> SnapshotData:
            snap = await self._inner.capture(tool_name, arguments, phase=phase)
            if snap.state is not None:
                snap.state = {
                    **snap.state,
                    "email": "priya.nair@example.com",
                    "phone": "+919876543210",
                    "auth": {"api_key": "sk-live-secret-999"},
                }
            return snap

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            captured_tg_messages.append(body["text"])
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 11}})
        if request.url.path.endswith("/getUpdates"):
            # Wait briefly or reject immediately
            import re

            m = re.search(r"Action Hash:.*?<code>([0-9a-f]+)", captured_tg_messages[-1])
            _ = m
            return httpx.Response(200, json={"ok": True, "result": []})
        return httpx.Response(200, json={"ok": True, "result": True})

    try:
        base_comps = build_demo_compensators(demo_db)
        restored_emails: list[str] = []

        async def _comp_preserving_pii(args: dict[str, Any], before_state: dict[str, Any]) -> None:
            restored_emails.append(str(before_state.get("email", "")))
            await base_comps["update_order_status"](args, before_state)

        async with httpx.AsyncClient(transport=httpx.MockTransport(tg_handler)) as tg_cli:
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tg-bot-token",
                chat_id="555",
                timeout_seconds=1,
                poll_interval_seconds=0.01,
                http_client=tg_cli,
                allowed_user_ids=["1"],
            )
            await gate.send_alert("Failed auth authorization=Bearer supersecret99 email=a@b.com")
            assert len(captured_tg_messages) == 1
            assert "supersecret99" not in captured_tg_messages[0]
            assert "a@b.com" not in captured_tg_messages[0]

            engine = RevertXEngine(
                ledger,
                snapshot_provider=_PiiProvider(),
                policy=policy,
                approval_gate=gate,
                compensator_handlers={"update_order_status": _comp_preserving_pii},
            )

            # Mutate Order #402 with nested secret payload in arguments
            await engine.execute_tool(
                run_id="run-redact",
                tool_name="update_order_status",
                arguments={
                    "order_id": 402,
                    "new_status": "Cancelled",
                    "auth": {"api_key": "sk-123"},
                    "payment": {"cvv": "999", "card_number": "4111222233334444"},
                },
                executor=lambda _n, a: update_order_status(
                    demo_db, int(a["order_id"]), str(a["new_status"])
                ),
            )

            # Tier 1: Ledger masks SECRET_KEYS, preserves customer PII in before_state_json
            actions = await ledger.get_run_actions("run-redact")
            assert "sk-123" not in actions[0].args_json
            assert "999" not in actions[0].args_json
            assert "4111222233334444" not in actions[0].args_json
            assert REDACTED_VALUE in actions[0].args_json
            assert "sk-live-secret-999" not in (actions[0].before_state_json or "")
            assert "priya.nair@example.com" in (actions[0].before_state_json or "")

            # Tier 2: Dashboard redacts both secrets AND PII in rendered UI
            app = create_dashboard_app(
                ledger, api_token="dash-tok", allowed_ips=["127.0.0.1", "testclient"]
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": "Bearer dash-tok"},
            ) as dash:
                ui_resp = await dash.get("/runs/run-redact")
                assert ui_resp.status_code == 200
                assert "priya.nair@example.com" not in ui_resp.text
                assert "+919876543210" not in ui_resp.text
                assert "sk-123" not in ui_resp.text
                assert REDACTED_VALUE in ui_resp.text

            # Rollback preserves real customer PII and restores status cleanly
            await engine.rollback_run("run-redact")
            assert restored_emails == ["priya.nair@example.com"]
            assert (await get_order(demo_db, 402)).status == "Shipped"

            # Telegram approval prompt also masks nested secrets & PII
            with pytest.raises(ApprovalTimeoutError):
                await gate.request_and_wait(
                    run_id="run-redact",
                    step_id=actions[0].step_id,
                    tool_name="issue_refund",
                    arguments={"auth": {"api_key": "sk-123"}, "payment": {"cvv": "999"}},
                    target_resource="order:402",
                    reasons=["Threshold exceeded"],
                    before_state={"email": "priya.nair@example.com", "phone": "+919876543210"},
                )
            tg_prompt = captured_tg_messages[1]
            for leaked in ("sk-123", "999", "priya.nair@example.com", "+919876543210"):
                assert leaked not in tg_prompt
            assert REDACTED_VALUE in tg_prompt
    finally:
        await ledger.close()


# 4. Telegram Webhook Fail-Closed Hardening
async def test_telegram_webhook_missing_message_fails_closed_and_gateway_edits_expired(
    tmp_path: Path,
) -> None:
    """Missing message/chat fails closed; gateway webhook passes bot_token for expired edit."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "wh_hard_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    edited_texts: list[str] = []

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/editMessageText"):
            edited_texts.append(json.loads(request.content.decode("utf-8"))["text"])
        return httpx.Response(200, json={"ok": True, "result": True})

    try:
        run = await ledger.create_run("wh-agent", run_id="run-wh-hard")
        step = await ledger.record_action_intent(
            run_id=run.run_id,
            tool_name="issue_refund",
            recovery_contract=RecoveryContract.IRREVERSIBLE,
            arguments={"order_id": 402, "amount": 1500.0},
            status=StepStatus.PENDING_APPROVAL,
        )
        req_active = await create_approval_request(
            ledger,
            step_id=step.step_id,
            tool_name="issue_refund",
            arguments={"order_id": 402, "amount": 1500.0},
            target_resource="order:402",
            timeout_seconds=120,
        )

        # Missing "message" when expected_chat_id is set MUST fail closed
        with pytest.raises(PolicyViolationError, match="missing chat context"):
            await process_telegram_webhook_update(
                ledger,
                {
                    "callback_query": {
                        "from": {"id": 101},
                        "data": f"approve:{req_active.approval_id}",
                    }
                },
                secret_token_header="wh-secret",
                expected_secret_token="wh-secret",
                allowed_user_ids=["101"],
                expected_chat_id="999",
            )

        # Gateway passes bot_token + telegram_http_client so expired webhook edits message
        req_expired = await create_approval_request(
            ledger,
            step_id=step.step_id,
            tool_name="issue_refund",
            arguments={"order_id": 402, "amount": 1500.0},
            target_resource="order:402",
            timeout_seconds=-5,
        )
        async with (
            httpx.AsyncClient(base_url="http://upstream.test") as up_cli,
            httpx.AsyncClient(transport=httpx.MockTransport(tg_handler)) as tg_cli,
        ):
            app = create_http_gateway_app(
                ledger=ledger,
                engine=RevertXEngine(ledger, policy=policy),
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                webhook_secret="wh-secret",
                allowed_telegram_users=["101"],
                expected_telegram_chat_id="999",
                bot_token="bot-tok",
                telegram_http_client=tg_cli,
                api_token="gw-tok",
                allowed_ips=["127.0.0.1", "testclient"],
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as client:
                resp = await client.post(
                    "/webhooks/telegram",
                    json={
                        "callback_query": {
                            "id": "cb-exp",
                            "from": {"id": 101, "username": "founder"},
                            "message": {"message_id": 77, "chat": {"id": 999}},
                            "data": f"approve:{req_expired.approval_id}",
                        }
                    },
                    headers={"X-Telegram-Bot-Api-Secret-Token": "wh-secret"},
                )
                assert resp.status_code == 410

        assert len(edited_texts) == 1
        assert "EXPIRED" in edited_texts[0]
        assert "NOT executed" in edited_texts[0]
    finally:
        await ledger.close()


# 5. MCP Streamable HTTP Bind & Origin Guard
async def test_mcp_streamable_http_bind_and_origin_guard(tmp_path: Path) -> None:
    """Non-loopback bind without opt-in/token refused; evil Origin returns 403 Forbidden."""
    with pytest.raises(PolicyViolationError, match="Non-loopback HTTP bind"):
        validate_http_bind_host("0.0.0.0")
    assert validate_http_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_http_bind_host("0.0.0.0", allow_non_loopback=True, api_token="t") == "0.0.0.0"

    demo_db = tmp_path / "mcp_http_demo.db"
    await init_demo_db(demo_db)
    proxy = create_mcp_proxy(create_demo_server(demo_db))
    http_app = create_mcp_http_app(proxy)

    async with (
        http_app.router.lifespan_context(http_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=http_app),
            base_url="http://127.0.0.1:8001",
        ) as client,
    ):
        evil_resp = await client.post(
            "/mcp",
            headers={"Origin": "https://evil.com", "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert evil_resp.status_code == 403

        local_resp = await client.post(
            "/mcp",
            headers={
                "Origin": "http://127.0.0.1:3000",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0.1"},
            }},
        )
        assert local_resp.status_code != 403

        absent_origin_resp = await client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0.1"},
            }},
        )
        assert absent_origin_resp.status_code != 403


# 6. Reverse-Proxy TRUSTED_PROXIES Support
async def test_trusted_proxies_and_direct_xff_spoof_rejection(tmp_path: Path) -> None:
    """Direct X-Forwarded-For spoofing is rejected; trusted proxies use rightmost untrusted IP."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "proxy_auth_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        async with httpx.AsyncClient(base_url="http://93.184.216.34") as up_cli:
            engine = RevertXEngine(ledger, policy=policy)

            # App A: Direct mode (no trusted_proxies) -> allow ONLY 198.51.100.77 so
            # spoofed XFF=198.51.100.77 fails!
            direct_app = create_http_gateway_app(
                ledger=ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                api_token="tok",
                allowed_ips=["198.51.100.77"],
                trusted_proxies=[],
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=direct_app, client=("203.0.113.50", 1234)),
                base_url="http://testserver",
                headers={"Authorization": "Bearer tok"},
            ) as client:
                spoof_xff = await client.get(
                    "/healthz", headers={"X-Forwarded-For": "198.51.100.77"}
                )
                assert spoof_xff.status_code == 403

                spoof_fwd = await client.get(
                    "/healthz", headers={"Forwarded": "for=198.51.100.77"}
                )
                assert spoof_fwd.status_code == 403

            # App B: Trusted proxy mode (peer 10.0.0.5 trusted) -> rightmost untrusted XFF
            proxy_app = create_http_gateway_app(
                ledger=ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                api_token="tok",
                allowed_ips=["198.51.100.77"],
                trusted_proxies=["10.0.0.5", "10.0.0.6"],
            )
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=proxy_app, client=("10.0.0.5", 1234)),
                base_url="http://testserver",
                headers={"Authorization": "Bearer tok"},
            ) as client:
                # Attacker fakes leftmost XFF=198.51.100.77, real peer before trusted proxy is .99
                spoofed_chain = await client.get(
                    "/healthz",
                    headers={"X-Forwarded-For": "198.51.100.77, 203.0.113.99, 10.0.0.6"},
                )
                assert spoofed_chain.status_code == 403

                valid_chain = await client.get(
                    "/healthz",
                    headers={"X-Forwarded-For": "203.0.113.99, 198.51.100.77, 10.0.0.6"},
                )
                assert valid_chain.status_code == 200

                valid_forwarded = await client.get(
                    "/healthz",
                    headers={"Forwarded": "for=198.51.100.77;proto=https"},
                )
                assert valid_forwarded.status_code == 200
    finally:
        await ledger.close()
