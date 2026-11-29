"""Integration tests for Milestone 6 HTTP Reverse Proxy Gateway and Telegram Webhooks."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

from revertx.adapters.http_gateway import create_http_gateway_app
from revertx.core.approvals import TelegramApprovalGate
from revertx.core.engine import RevertXEngine
from revertx.core.http_proxy import (
    DEFAULT_DEMO_HTTP_ROUTES,
    HttpUpstreamSnapshotProvider,
    build_http_compensators,
)
from revertx.core.ledger import LedgerStore
from revertx.core.models import RunStatus, StepStatus
from revertx.core.policy import load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def _make_fake_rest_upstream(
    *, include_etag: bool = True, include_version: bool = False
) -> tuple[httpx.MockTransport, dict[int, dict[str, Any]]]:
    """Simulate a language-agnostic external REST API (with ETag or SHA-256 fallback)."""
    orders: dict[int, dict[str, Any]] = {
        401: {"order_id": 401, "amount": 850.0, "status": "Delivered", "refunded_amount": 0.0},
        402: {"order_id": 402, "amount": 1500.0, "status": "Shipped", "refunded_amount": 0.0},
        403: {"order_id": 403, "amount": 3200.0, "status": "Processing", "refunded_amount": 0.0},
        404: {"order_id": 404, "amount": 499.0, "status": "Delivered", "refunded_amount": 0.0},
        405: {"order_id": 405, "amount": 2100.0, "status": "Shipped", "refunded_amount": 0.0},
        406: {"order_id": 406, "amount": 950.0, "status": "Shipped", "refunded_amount": 0.0},
    }
    rev = {"counter": 1}

    def _headers(order_id: int) -> dict[str, str]:
        if include_etag:
            return {"ETag": f'W/"order-{order_id}-v{rev["counter"]}"'}
        return {}

    def _payload(order: dict[str, Any]) -> dict[str, Any]:
        out = dict(order)
        if include_version:
            out["version"] = rev["counter"]
        return out

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/orders":
            return httpx.Response(200, json=[_payload(o) for o in orders.values()])

        if path.startswith("/orders/") and path.endswith("/refund") and request.method == "POST":
            oid = int(path.split("/")[2])
            body = json.loads(request.content.decode("utf-8"))
            orders[oid]["refunded_amount"] += float(body["amount"])
            rev["counter"] += 1
            return httpx.Response(200, json=_payload(orders[oid]), headers=_headers(oid))

        if path.startswith("/orders/"):
            oid = int(path.split("/")[2])
            if oid not in orders:
                return httpx.Response(404, json={"detail": "Not found"})
            if request.method == "GET":
                return httpx.Response(200, json=_payload(orders[oid]), headers=_headers(oid))
            if request.method == "PATCH":
                body = json.loads(request.content.decode("utf-8"))
                orders[oid]["status"] = body.get("new_status") or body.get("status")
                rev["counter"] += 1
                return httpx.Response(200, json=_payload(orders[oid]), headers=_headers(oid))

        if path == "/orders" and request.method == "DELETE":
            body = json.loads(request.content.decode("utf-8"))
            for oid in body.get("order_ids", []):
                orders.pop(int(oid), None)
            return httpx.Response(200, json={"deleted": body.get("order_ids", [])})

        return httpx.Response(404, json={"detail": "Route not found"})

    return httpx.MockTransport(handler), orders


def test_http_gateway_under_250_lines() -> None:
    """Verify http_gateway.py stays under 250 lines per rules.md Rule 7."""
    lines = Path("src/revertx/adapters/http_gateway.py").read_text(encoding="utf-8").splitlines()
    assert len(lines) < 250


async def test_http_gateway_scenario_a_via_telegram_webhook_and_scenario_b(
    tmp_path: Path,
) -> None:
    """Verify HTTP Gateway handles Scenario A via Telegram webhook and blocks Scenario B."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "gw_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    rest_transport, orders = _make_fake_rest_upstream(include_etag=True, include_version=False)

    tg_state: dict[str, Any] = {"approval_id": None}
    approval_sent = asyncio.Event()

    def tg_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sendMessage"):
            body = json.loads(request.content.decode("utf-8"))
            cb = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            tg_state["approval_id"] = cb.split(":", 1)[1]
            approval_sent.set()
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 10}})
        return httpx.Response(200, json={"ok": True, "result": True})

    try:
        async with (
            httpx.AsyncClient(transport=rest_transport, base_url="http://upstream.test") as up_cli,
            httpx.AsyncClient(transport=httpx.MockTransport(tg_handler)) as tg_cli,
        ):
            gate = TelegramApprovalGate(
                ledger,
                bot_token="tg-tok",
                chat_id="tg-chat",
                timeout_seconds=10,
                poll_interval_seconds=0.01,
                http_client=tg_cli,
                use_webhook=True,
                allowed_user_ids=["99"],
            )
            provider = HttpUpstreamSnapshotProvider(up_cli, DEFAULT_DEMO_HTTP_ROUTES)
            handlers = build_http_compensators(DEFAULT_DEMO_HTTP_ROUTES, up_cli)
            engine = RevertXEngine(
                ledger,
                snapshot_provider=provider,
                policy=policy,
                approval_gate=gate,
                compensator_handlers=handlers,
            )
            app = create_http_gateway_app(
                ledger=ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                webhook_secret="super-secret-hook",
                allowed_telegram_users=["99"],
                api_token="gw-test-token",
                allowed_ips=["127.0.0.1", "testclient"],
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.test",
                headers={"Authorization": "Bearer gw-test-token"},
            ) as gw:
                # 1. Bad webhook secret fails closed (403)
                bad_wh = await gw.post(
                    "/webhooks/telegram",
                    json={"callback_query": {"data": "approve:fake"}},
                    headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
                )
                assert bad_wh.status_code == 403

                # 2. Unclassified write route fails closed (403)
                unclassified = await gw.post("/admin/wipe", json={})
                assert unclassified.status_code == 403

                # 3. Scenario A over HTTP: PATCH -> Cancelled, then POST refund 15000
                patch_resp = await gw.patch(
                    "/orders/402",
                    json={"new_status": "Cancelled"},
                    headers={"X-RevertX-Run-Id": "run-http-a"},
                )
                assert patch_resp.status_code == 200
                assert orders[402]["status"] == "Cancelled"

                async def _send_reject_webhook() -> None:
                    await asyncio.wait_for(approval_sent.wait(), timeout=5.0)
                    wh_resp = await gw.post(
                        "/webhooks/telegram",
                        json={
                            "callback_query": {
                                "id": "cb-wh",
                                "from": {"id": 99, "username": "wh_admin"},
                                "data": f"reject:{tg_state['approval_id']}",
                            }
                        },
                        headers={"X-Telegram-Bot-Api-Secret-Token": "super-secret-hook"},
                    )
                    assert wh_resp.status_code == 200
                    assert wh_resp.json()["decision"] == "REJECTED"

                refund_task = asyncio.create_task(
                    gw.post(
                        "/orders/402/refund",
                        json={"amount": 15000.0},
                        headers={"X-RevertX-Run-Id": "run-http-a"},
                    )
                )
                await _send_reject_webhook()
                refund_resp = await refund_task
                assert refund_resp.status_code == 403
                assert orders[402]["refunded_amount"] == 0.0
                assert orders[402]["status"] == "Shipped"

                run_a = await ledger.get_run("run-http-a")
                assert run_a is not None and run_a.status == RunStatus.ROLLED_BACK

                # 4. Scenario B over HTTP: bulk DELETE targeting 6 orders blocked 403
                bulk_resp = await gw.request(
                    "DELETE",
                    "/orders",
                    json={"order_ids": [401, 402, 403, 404, 405, 406]},
                    headers={"X-RevertX-Run-Id": "run-http-b"},
                )
                assert bulk_resp.status_code == 403
                assert len(orders) == 6
    finally:
        await ledger.close()


async def test_http_gateway_etag_and_body_hash_occ_conflict(tmp_path: Path) -> None:
    """Verify ETag / SHA-256 body hash fallback stops rollback as 409 ROLLBACK_CONFLICT."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "gw_occ.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    # Disable integer version AND ETag to exercise pure canonical JSON SHA-256 fallback!
    rest_transport, orders = _make_fake_rest_upstream(include_etag=False, include_version=False)

    try:
        async with httpx.AsyncClient(
            transport=rest_transport, base_url="http://upstream.test"
        ) as up_cli:
            provider = HttpUpstreamSnapshotProvider(up_cli, DEFAULT_DEMO_HTTP_ROUTES)
            handlers = build_http_compensators(DEFAULT_DEMO_HTTP_ROUTES, up_cli)
            engine = RevertXEngine(
                ledger,
                snapshot_provider=provider,
                policy=policy,
                compensator_handlers=handlers,
            )
            app = create_http_gateway_app(
                ledger=ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                api_token="gw-test-token",
                allowed_ips=["127.0.0.1", "testclient"],
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.test",
                headers={"Authorization": "Bearer gw-test-token"},
            ) as gw:
                resp = await gw.patch(
                    "/orders/402",
                    json={"new_status": "Cancelled"},
                    headers={"X-RevertX-Run-Id": "run-http-occ"},
                )
                assert resp.status_code == 200

            # External actor modifies Order #402 directly -> body SHA-256 hash changes
            orders[402]["status"] = "OnHold"

            report = await engine.rollback_run("run-http-occ", raise_on_failure=False)
            assert len(report.conflict_steps) == 1
            assert report.final_run_status == RunStatus.FAILED
            assert orders[402]["status"] == "OnHold"
            actions = await ledger.get_run_actions("run-http-occ")
            assert actions[0].status == StepStatus.ROLLBACK_CONFLICT
    finally:
        await ledger.close()
