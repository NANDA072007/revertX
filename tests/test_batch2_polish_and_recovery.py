"""Regression tests for Batch 2 Pre-Ship Fixes (UX, Adapter API, Recovery, Portability)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DemoStoreSnapshotProvider, build_demo_compensators
from demo_store.tools import get_order, issue_refund, update_order_status
from fastmcp import Client

from revertx import RevertXClient, cli, protect
from revertx.adapters.http_gateway import create_http_gateway_app
from revertx.adapters.mcp_proxy import (
    _mcp_run_var,
    create_mcp_http_app,
    create_mcp_proxy,
)
from revertx.core.approvals import (
    ApprovalDecision,
    create_approval_request,
    resolve_approval_atomic,
)
from revertx.core.config import RevertXSettings
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import RevertXConfigurationError, SnapshotCaptureError
from revertx.core.http_proxy import (
    DEFAULT_DEMO_HTTP_ROUTES,
    HttpUpstreamSnapshotProvider,
    build_http_compensators,
)
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, RunStatus, SnapshotData, StepStatus
from revertx.core.policy import load_policy


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


# 1. Clean-Room CLI UX & revertx init
def test_cli_bare_help_init_and_friendly_missing_policy(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bare revertx prints help; init scaffolds policy & env; missing policy exits cleanly."""
    monkeypatch.chdir(tmp_path)

    cli.main([])
    bare_out = capsys.readouterr().out
    assert "usage: revertx" in bare_out
    assert "init" in bare_out

    # Missing policy fails cleanly with SystemExit(1) & actionable message (no traceback)
    with pytest.raises(SystemExit) as missing_exc:
        cli.main(["dashboard", "--policy", str(tmp_path / "missing.yaml")])
    assert missing_exc.value.code == 1
    assert "revertx init" in capsys.readouterr().err

    # revertx init scaffolds starter files without overwriting unless --force is passed
    with pytest.raises(SystemExit) as init_exc:
        cli.main(["init"])
    assert init_exc.value.code == 0
    init_out = capsys.readouterr().out
    assert (tmp_path / "policies" / "policy.yaml").is_file()
    assert (tmp_path / ".env.example").is_file()
    assert "Created:" in init_out
    assert "revertx check-policy" in init_out

    # Edit marker to verify idempotent no-overwrite without --force
    (tmp_path / ".env.example").write_text("# custom\n", encoding="utf-8")
    with pytest.raises(SystemExit) as skip_exc:
        cli.main(["init"])
    assert skip_exc.value.code == 0
    assert "Skipped (already exists)" in capsys.readouterr().out
    assert (tmp_path / ".env.example").read_text(encoding="utf-8") == "# custom\n"

    with pytest.raises(SystemExit) as force_exc:
        cli.main(["init", "--force"])
    assert force_exc.value.code == 0
    assert "Overwrote:" in capsys.readouterr().out
    assert "REVERTX_ALLOW_LOCAL_UPSTREAM=false" in (tmp_path / ".env.example").read_text(
        encoding="utf-8"
    )

    with pytest.raises(SystemExit) as chk_exc:
        cli.main(["check-policy"])
    assert chk_exc.value.code == 0
    assert "Policy OK" in capsys.readouterr().out


# 2. SDK Public Engine Registration, Typed Config Error & Un-Sessioned Step Chaining
async def test_sdk_unsessioned_chaining_typed_error_and_public_registration(
    tmp_path: Path,
) -> None:
    """@protect chains steps even outside session() and raises SnapshotCaptureError cleanly."""
    demo_db = tmp_path / "sdk2_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "sdk2_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        async with RevertXClient(ledger, policy=policy) as client:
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

            @protect(
                client,
                tool_name="update_order_status",
                recovery_contract=RecoveryContract.COMPENSATABLE,
                snapshot_fn=_snap,
                compensator_fn=_comp,
            )
            async def set_status(order_id: int, new_status: str) -> str:
                return (await update_order_status(demo_db, order_id, new_status)).new_status

            @protect(
                client,
                tool_name="issue_refund",
                recovery_contract=RecoveryContract.IRREVERSIBLE,
                snapshot_fn=None,
            )
            async def missing_snap_refund(order_id: int, amount: float) -> float:
                return (await issue_refund(demo_db, order_id, amount)).total_refunded

            # Missing snapshot_fn raises typed RevertX SnapshotCaptureError wrapping ConfigError
            with pytest.raises(SnapshotCaptureError) as exc_info:
                await missing_snap_refund(402, 100.0)
            assert isinstance(exc_info.value.__cause__, RevertXConfigurationError)

            # Sequential calls outside client.session() still share run_id & chain parent_step_id
            await set_status(402, "Cancelled")
            await set_status(403, "Cancelled")

            actions = await ledger.get_run_actions(client.default_run_id)
            executed = [a for a in actions if a.status == StepStatus.EXECUTED]
            assert len(executed) == 2
            assert executed[1].parent_step_id == executed[0].step_id

            report = await client.rollback(client.default_run_id)
            assert report.final_run_status == RunStatus.ROLLED_BACK
            assert (await get_order(demo_db, 402)).status == "Shipped"
            assert (await get_order(demo_db, 403)).status == "Processing"
    finally:
        await ledger.close()


# 3. MCP PENDING_APPROVAL Distinct Return & Concurrent Run Step Isolation
async def test_mcp_proxy_pending_approval_status_and_concurrent_run_isolation(
    tmp_path: Path,
) -> None:
    """MCP retries return [RevertX PENDING_APPROVAL]; concurrent runs isolate parent steps."""
    demo_db = tmp_path / "mcp_batch2_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "mcp_batch2_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    first_sent = asyncio.Event()
    release_gate = asyncio.Event()

    class _ManualGate:
        async def send_alert(self, _msg: str) -> None:
            return None

        async def request_and_wait(
            self,
            *,
            run_id: str,
            step_id: str,
            tool_name: str,
            arguments: dict[str, Any],
            target_resource: str,
            reasons: list[str],
            before_state: dict[str, Any] | None,
        ) -> Any:
            rec = await create_approval_request(
                ledger,
                step_id=step_id,
                tool_name=tool_name,
                arguments=arguments,
                target_resource=target_resource,
                timeout_seconds=120,
            )
            first_sent.set()
            await release_gate.wait()
            return await resolve_approval_atomic(
                ledger,
                rec.approval_id,
                decision=ApprovalDecision.APPROVED,
                expected_action_hash=rec.action_hash,
                decided_by="founder",
            )

    try:
        upstream = create_demo_server(demo_db)
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            approval_gate=_ManualGate(),
        )
        proxy = create_mcp_proxy(upstream, run_id="run-mcp-pending", engine=engine)

        async with Client(proxy) as client:
            t1 = asyncio.create_task(
                client.call_tool("issue_refund", {"order_id": 403, "amount": 2000.0})
            )
            await asyncio.wait_for(first_sent.wait(), timeout=5.0)

            retry_res = await client.call_tool(
                "issue_refund",
                {"order_id": 403, "amount": 2000.0},
                raise_on_error=False,
            )
            assert retry_res.is_error is True
            text = str(retry_res.content[0].text)
            assert "[RevertX PENDING_APPROVAL]" in text
            assert "run_id=run-mcp-pending" in text
            assert "approval_id=" in text
            assert "[RevertX BLOCKED]" not in text

            release_gate.set()
            await t1

        # Concurrent execution under isolated ContextVar run_ids never cross-wires parents
        async def _run_sequence(run_id: str, order_id: int) -> None:
            tok = _mcp_run_var.set(run_id)
            try:
                async with Client(proxy) as c:
                    await c.call_tool(
                        "update_order_status", {"order_id": order_id, "new_status": "Cancelled"}
                    )
                    await c.call_tool(
                        "update_order_status", {"order_id": order_id, "new_status": "Processing"}
                    )
            finally:
                _mcp_run_var.reset(tok)

        await asyncio.gather(_run_sequence("run-iso-a", 401), _run_sequence("run-iso-b", 402))
        acts_a = await ledger.get_run_actions("run-iso-a")
        acts_b = await ledger.get_run_actions("run-iso-b")
        assert len(acts_a) == 2 and len(acts_b) == 2
        assert acts_a[1].parent_step_id == acts_a[0].step_id
        assert acts_b[1].parent_step_id == acts_b[0].step_id
    finally:
        await ledger.close()


# 4. Automatic Real Lifespan Crash Recovery (No Manual Helper Call)
async def test_real_gateway_sdk_and_mcp_lifespan_recover_stranded_runs_automatically(
    tmp_path: Path,
) -> None:
    """Booting http_gateway, RevertXClient, and mcp HTTP lifespan recovers stranded runs."""
    # A. Real http_gateway lifespan recovery
    orders = {
        402: {"order_id": 402, "amount": 1500.0, "status": "Shipped", "version": 1},
    }

    def rest_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orders/402" and request.method == "GET":
            return httpx.Response(200, json=orders[402])
        if request.url.path == "/orders/402" and request.method == "PATCH":
            body = json.loads(request.content.decode("utf-8"))
            orders[402]["status"] = body["status"]
            orders[402]["version"] += 1
            return httpx.Response(200, json=orders[402])
        return httpx.Response(404)

    gw_ledger = LedgerStore(_sqlite_url(tmp_path / "gw_rec_ledger.db"))
    await gw_ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    try:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(rest_handler), base_url="http://93.184.216.34"
        ) as up_cli:
            provider = HttpUpstreamSnapshotProvider(up_cli, DEFAULT_DEMO_HTTP_ROUTES)
            handlers = build_http_compensators(DEFAULT_DEMO_HTTP_ROUTES, up_cli)
            engine = RevertXEngine(
                gw_ledger, snapshot_provider=provider, policy=policy, compensator_handlers=handlers
            )
            step, _ = await engine.execute_tool(
                run_id="run-gw-crash",
                tool_name="update_order_status",
                arguments={"order_id": 402, "new_status": "Cancelled"},
                executor=lambda _n, _a: up_cli.patch("/orders/402", json={"status": "Cancelled"}),
            )
            assert orders[402]["status"] == "Cancelled"
            await gw_ledger.transition_step_status(step.step_id, StepStatus.COMPENSATING)
            await gw_ledger.update_run_status("run-gw-crash", RunStatus.COMPENSATING)

            gw_app = create_http_gateway_app(
                ledger=gw_ledger,
                engine=engine,
                upstream_client=up_cli,
                routes=DEFAULT_DEMO_HTTP_ROUTES,
                api_token="tok",
                allowed_ips=["127.0.0.1"],
            )
            async with gw_app.router.lifespan_context(gw_app):
                assert orders[402]["status"] == "Shipped"
                run_rec = await gw_ledger.get_run("run-gw-crash")
                assert run_rec is not None and run_rec.status == RunStatus.ROLLED_BACK
    finally:
        await gw_ledger.close()

    # B. Real async with RevertXClient & create_mcp_http_app lifespan recovery
    demo_db = tmp_path / "mcp_rec_demo.db"
    await init_demo_db(demo_db)
    sdk_ledger = LedgerStore(_sqlite_url(tmp_path / "sdk_rec_ledger.db"))
    await sdk_ledger.init_schema()
    try:
        eng2 = RevertXEngine(
            sdk_ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            compensator_handlers=build_demo_compensators(demo_db),
        )
        step2, _ = await eng2.execute_tool(
            run_id="run-mcp-crash",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await sdk_ledger.transition_step_status(step2.step_id, StepStatus.COMPENSATING)
        await sdk_ledger.update_run_status("run-mcp-crash", RunStatus.COMPENSATING)

        proxy = create_mcp_proxy(create_demo_server(demo_db), engine=eng2)
        mcp_app = create_mcp_http_app(proxy, engine=eng2)
        async with mcp_app.router.lifespan_context(mcp_app):
            assert (await get_order(demo_db, 402)).status == "Shipped"
            r2 = await sdk_ledger.get_run("run-mcp-crash")
            assert r2 is not None and r2.status == RunStatus.ROLLED_BACK

        # C. Real async with RevertXClient automatic startup recovery
        await update_order_status(demo_db, 402, "Cancelled")
        step3, _ = await eng2.execute_tool(
            run_id="run-sdk-crash",
            tool_name="update_order_status",
            arguments={"order_id": 403, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await sdk_ledger.transition_step_status(step3.step_id, StepStatus.COMPENSATING)
        await sdk_ledger.update_run_status("run-sdk-crash", RunStatus.COMPENSATING)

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

        async def _comp_order(_args: dict[str, Any], before_state: dict[str, Any]) -> None:
            await update_order_status(
                demo_db, int(before_state["order_id"]), str(before_state["status"])
            )

        sdk_client = RevertXClient(sdk_ledger, policy=policy)

        @sdk_client.protect(
            tool_name="update_order_status",
            recovery_contract=RecoveryContract.COMPENSATABLE,
            snapshot_fn=_snap_order,
            compensator_fn=_comp_order,
        )
        async def _sdk_update(order_id: int, new_status: str) -> str:
            return (await update_order_status(demo_db, order_id, new_status)).new_status

        _ = _sdk_update
        async with sdk_client:
            assert (await get_order(demo_db, 403)).status == "Processing"
            r3 = await sdk_ledger.get_run("run-sdk-crash")
            assert r3 is not None and r3.status == RunStatus.ROLLED_BACK
    finally:
        await sdk_ledger.close()


def test_allow_local_upstream_defaults_false_and_adapter_caps() -> None:
    """allow_local_upstream defaults fail-closed; adapters respect Rule 7 250-line soft cap."""
    settings = RevertXSettings()
    assert settings.allow_local_upstream is False
    for path_str in (
        "src/revertx/adapters/mcp_proxy.py",
        "src/revertx/adapters/mcp_http.py",
        "src/revertx/adapters/sdk.py",
        "src/revertx/adapters/http_gateway.py",
    ):
        assert len(Path(path_str).read_text(encoding="utf-8").splitlines()) < 250
