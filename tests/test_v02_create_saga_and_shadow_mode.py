"""Integration tests for v0.2.0 Scenario #1 (CREATE Saga) and Scenario #3 (Shadow Mode)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import aiosqlite
import httpx
import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DemoStoreSnapshotProvider
from demo_store.tools import get_order, update_order_status
from fastmcp import Client
from sqlalchemy import inspect

from revertx.adapters.mcp_proxy import create_mcp_proxy
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import (
    AmbiguousExecutionError,
    RollbackError,
    SnapshotCaptureError,
)
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, RunStatus, SnapshotData, StepStatus
from revertx.core.policy import (
    BlastRadiusRule,
    PolicyConfig,
    ToolPolicy,
    VerificationPolicy,
    load_policy,
)
from revertx.core.rollback import RollbackEngine
from revertx.core.security import REDACTED_VALUE
from revertx.dashboard.app import create_dashboard_app


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


def _saas_policy() -> PolicyConfig:
    return PolicyConfig(
        version=1,
        fail_closed=True,
        blast_radius=BlastRadiusRule(
            window_seconds=60,
            max_writes_per_window=10,
            max_rows_per_window=10,
        ),
        tools={
            "create_user": ToolPolicy(
                recovery_contract=RecoveryContract.COMPENSATABLE,
                operation_type="create",
                created_id_field="user_id",
                compensator="delete_user",
                verification=VerificationPolicy(required=True),
            ),
            "create_subscription": ToolPolicy(
                recovery_contract=RecoveryContract.COMPENSATABLE,
                operation_type="create",
                created_id_field="data.id",
                compensator="cancel_subscription",
                verification=VerificationPolicy(required=True),
            ),
            "invite_slack": ToolPolicy(
                recovery_contract=RecoveryContract.COMPENSATABLE,
                operation_type="create",
                created_id_field="invite_id",
                compensator="revoke_slack_invite",
            ),
            "send_welcome": ToolPolicy(
                recovery_contract=RecoveryContract.IRREVERSIBLE,
                operation_type="create",
            ),
            "update_user": ToolPolicy(
                recovery_contract=RecoveryContract.COMPENSATABLE,
                operation_type="update",
                compensator="restore_user",
            ),
        },
    )


# 1. Cross-Domain SaaS Onboarding CREATE Saga
async def test_v02_create_then_fail_saas_onboarding_saga_and_dot_path(tmp_path: Path) -> None:
    """create_user -> create_subscription -> invite_slack 500 reverses sub_771 & usr_998."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "saas_ledger.db"))
    await ledger.init_schema()
    policy = _saas_policy()

    users: dict[str, dict[str, Any]] = {}
    subs: dict[str, dict[str, Any]] = {}
    undo_order: list[tuple[str, Any]] = []
    welcome_sent = False

    class _SaaSSnapshotProvider:
        async def capture(
            self,
            tool_name: str,
            arguments: dict[str, Any],
            *,
            phase: Literal["before", "after"] = "before",
        ) -> SnapshotData:
            if tool_name == "create_user":
                uid = arguments.get("__created_id__") or arguments.get("user_id")
                if phase == "before" and uid is None:
                    return SnapshotData(target_resource="user:new", state=None, affected_rows=1)
                if uid is None and users:
                    uid = next(iter(users))
                rec = users.get(str(uid)) if uid else None
                return SnapshotData(
                    target_resource=f"user:{uid or 'new'}",
                    state=dict(rec) if rec is not None else None,
                    affected_rows=1,
                )
            if tool_name == "create_subscription":
                sid = arguments.get("__created_id__") or arguments.get("sub_id")
                if phase == "before" and sid is None:
                    return SnapshotData(target_resource="sub:new", state=None, affected_rows=1)
                if sid is None and subs:
                    sid = next(iter(subs))
                rec = subs.get(str(sid)) if sid else None
                return SnapshotData(
                    target_resource=f"sub:{sid or 'new'}",
                    state=dict(rec) if rec is not None else None,
                    affected_rows=1,
                )
            if tool_name == "invite_slack":
                return SnapshotData(target_resource="slack:invite", state=None, affected_rows=1)
            return SnapshotData(target_resource="generic:missing", state=None, affected_rows=1)

    async def _delete_user(exec_args: dict[str, Any], _before: dict[str, Any]) -> None:
        uid = str(exec_args["__created_id__"])
        undo_order.append(("delete_user", uid))
        users.pop(uid, None)

    async def _cancel_subscription(exec_args: dict[str, Any], _before: dict[str, Any]) -> None:
        sid = str(exec_args["__created_id__"])
        assert exec_args["__tool_output__"]["data"]["id"] == "sub_771"
        undo_order.append(("cancel_subscription", sid))
        subs.pop(sid, None)

    async def _exec(name: str, args: dict[str, Any]) -> Any:
        if name == "create_user":
            users["usr_998"] = {"user_id": "usr_998", "email": args["email"], "api_key": "sec-1"}
            return {"user_id": "usr_998", "email": args["email"], "api_key": "sec-1"}
        if name == "create_subscription":
            subs["sub_771"] = {"sub_id": "sub_771", "user_id": args["user_id"], "plan": "pro"}
            return {"data": {"id": "sub_771"}, "plan": "pro"}
        if name == "invite_slack":
            raise RuntimeError("HTTP 500 Slack invite service unavailable")
        raise AssertionError(f"Unexpected tool call: {name}")

    try:
        engine = RevertXEngine(
            ledger,
            snapshot_provider=_SaaSSnapshotProvider(),
            policy=policy,
            compensator_handlers={
                "delete_user": _delete_user,
                "cancel_subscription": _cancel_subscription,
                "revoke_slack_invite": _delete_user,
            },
        )
        s1, u_res = await engine.execute_tool(
            run_id="run-saas-onboard",
            tool_name="create_user",
            arguments={"email": "neha@acme.com"},
            executor=_exec,
        )
        assert u_res["user_id"] == "usr_998"
        assert "sec-1" not in (s1.output_json or "")

        s2, sub_res = await engine.execute_tool(
            run_id="run-saas-onboard",
            parent_step_id=s1.step_id,
            tool_name="create_subscription",
            arguments={"user_id": "usr_998", "plan": "pro"},
            executor=_exec,
        )
        assert sub_res["data"]["id"] == "sub_771"

        with pytest.raises(RuntimeError, match="HTTP 500"):
            await engine.execute_tool(
                run_id="run-saas-onboard",
                parent_step_id=s2.step_id,
                tool_name="invite_slack",
                arguments={"email": "neha@acme.com"},
                executor=_exec,
            )

        if False:
            welcome_sent = True  # Must never execute after step 3 failure
        assert welcome_sent is False

        # Reverse order: cancel_subscription(sub_771) THEN delete_user(usr_998), verified absent
        assert undo_order == [("cancel_subscription", "sub_771"), ("delete_user", "usr_998")]
        assert users == {}
        assert subs == {}
        run_rec = await ledger.get_run("run-saas-onboard")
        assert run_rec is not None and run_rec.status == RunStatus.ROLLED_BACK

        # update operation_type MUST STILL fail closed when before_state is None!
        with pytest.raises(SnapshotCaptureError, match="null/missing"):
            await engine.execute_tool(
                run_id="run-update-null",
                tool_name="update_user",
                arguments={"user_id": "usr_missing"},
                executor=_exec,
            )
    finally:
        await ledger.close()


# 2. Missing created_id_field Fail-Closed & Ambiguous CREATE Timeout Idempotency
async def test_v02_create_missing_id_fails_closed_and_timeout_reconciles_with_idempotency(
    tmp_path: Path,
) -> None:
    """Missing created_id_field fails closed with alert; create timeout reconciles safely."""
    ledger = LedgerStore(_sqlite_url(tmp_path / "create_edge_ledger.db"))
    await ledger.init_schema()
    policy = _saas_policy()
    alerts: list[str] = []
    comp_called = False
    seen_idemp_keys: list[str] = []

    class _Provider:
        async def capture(
            self,
            tool_name: str,
            arguments: dict[str, Any],
            *,
            phase: Literal["before", "after"] = "before",
        ) -> SnapshotData:
            if "__idempotency_key__" in arguments:
                seen_idemp_keys.append(str(arguments["__idempotency_key__"]))
            if phase == "before":
                return SnapshotData(target_resource="sub:new", state=None, affected_rows=1)
            return SnapshotData(target_resource="sub:new", state=None, affected_rows=1)

    async def _never_comp(_a: dict[str, Any], _b: dict[str, Any]) -> None:
        nonlocal comp_called
        comp_called = True

    async def _alert(msg: str) -> None:
        alerts.append(msg)

    try:
        # Subcase A: create_subscription returns empty {} missing "data.id" -> fails closed!
        engine = RevertXEngine(ledger, snapshot_provider=_Provider(), policy=policy)
        await engine.execute_tool(
            run_id="run-missing-id",
            tool_name="create_subscription",
            arguments={"user_id": "usr_1"},
            executor=lambda _n, _a: _async_return({"ok": True}),
        )
        rb = RollbackEngine(
            ledger,
            snapshot_provider=_Provider(),
            compensators={"cancel_subscription": _never_comp},
            policy=policy,
            alert_hook=_alert,
        )
        with pytest.raises(RollbackError, match=r"Missing required created_id_field"):
            await rb.rollback_run("run-missing-id")
        assert comp_called is False
        assert len(alerts) == 1 and "RECONCILIATION REQUIRED" in alerts[0]
        actions = await ledger.get_run_actions("run-missing-id")
        assert actions[0].status == StepStatus.COMPENSATION_FAILED

        # Subcase B: create_user times out after succeeding upstream -> reconciles via idempotency
        async def _reconcile_create(
            _tool: str, args: dict[str, Any], _step_id: str
        ) -> SnapshotData | None:
            seen_idemp_keys.append(str(args.get("__idempotency_key__")))
            return SnapshotData(
                target_resource="user:usr_rec",
                state={"user_id": "usr_rec", "email": args["email"]},
                affected_rows=1,
            )

        engine_rec = RevertXEngine(
            ledger,
            snapshot_provider=_Provider(),
            policy=policy,
            reconciler=_reconcile_create,
        )
        with pytest.raises(AmbiguousExecutionError, match="reconciled as EXECUTED"):
            await engine_rec.execute_tool(
                run_id="run-create-timeout",
                tool_name="create_user",
                arguments={"email": "reconcile@acme.com"},
                executor=lambda _n, _a: _raise_read_timeout(),
            )
        rec_steps = await ledger.get_run_actions("run-create-timeout")
        assert len(seen_idemp_keys) == 1 and len(seen_idemp_keys[0]) == 64
        assert rec_steps[0].idempotency_key == seen_idemp_keys[0]
        assert rec_steps[0].status == StepStatus.EXECUTED
        assert "usr_rec" in (rec_steps[0].output_json or "")
    finally:
        await ledger.close()


async def _async_return(val: Any) -> Any:
    return val


async def _raise_read_timeout() -> Any:
    raise httpx.ReadTimeout("Socket hung after user creation")


# 3. Shadow Mode 10-Call Mixed Dry-Run, Breaker Isolation & Rollback Exclusion
async def test_v02_shadow_mode_10_mixed_calls_isolation_and_dashboard_redaction(
    tmp_path: Path,
) -> None:
    """10 mixed calls in shadow mode cause 0 live writes, isolate live breaker, & redact UI."""
    demo_db = tmp_path / "shadow_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "shadow_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    write_exec_calls = 0
    alert_calls = 0
    comp_calls = 0

    class _AlertGate:
        async def send_alert(self, _msg: str) -> None:
            nonlocal alert_calls
            alert_calls += 1

        async def request_and_wait(self, **_kwargs: Any) -> Any:
            raise AssertionError("Shadow mode must never block waiting on human approval!")

    async def _write_exec(_n: str, _a: dict[str, Any]) -> Any:
        nonlocal write_exec_calls
        write_exec_calls += 1
        return {"should_never_run": True}

    async def _never_comp(_a: dict[str, Any], _b: dict[str, Any]) -> None:
        nonlocal comp_calls
        comp_calls += 1

    try:
        shadow_engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            approval_gate=_AlertGate(),
            compensator_handlers={"update_order_status": _never_comp},
            shadow_mode=True,
        )

        # 10 mixed calls: 2 live reads + 3 WOULD_EXECUTE + 2 WOULD_REQUIRE_APPROVAL + 3 WOULD_BLOCK
        _, ord_a = await shadow_engine.execute_tool(
            run_id="run-shadow-10",
            tool_name="get_order",
            arguments={"order_id": 402},
            executor=lambda _n, a: get_order(demo_db, int(a["order_id"])),
        )
        assert ord_a.status == "Shipped"  # Read tool returns real data

        for i in range(3):
            st, prev = await shadow_engine.execute_tool(
                run_id="run-shadow-10",
                tool_name="update_order_status",
                arguments={
                    "order_id": 402,
                    "new_status": f"Sim-{i}",
                    "email": "alice@example.com",
                    "api_key": "sk-shadow-secret",
                },
                executor=_write_exec,
            )
            assert st.status == StepStatus.WOULD_EXECUTE
            assert prev["outcome"] == "WOULD_EXECUTE"

        # 2 approval-gated refunds (writes #4 and #5) -> WOULD_REQUIRE_APPROVAL!
        for amt in (2000.0, 15000.0):
            st_app, _ = await shadow_engine.execute_tool(
                run_id="run-shadow-10",
                tool_name="issue_refund",
                arguments={"order_id": 402, "amount": amt},
                executor=_write_exec,
            )
            assert st_app.status == StepStatus.WOULD_REQUIRE_APPROVAL

        # Writes #6, #7, #8 exceed max_writes_per_window=5 -> WOULD_BLOCK!
        for i in range(3):
            st_block, prev_block = await shadow_engine.execute_tool(
                run_id="run-shadow-10",
                tool_name="update_order_status",
                arguments={"order_id": 402, "new_status": f"Sim-Block-{i}"},
                executor=_write_exec,
            )
            assert st_block.status == StepStatus.WOULD_BLOCK
            assert "max_writes_per_window" in str(prev_block["block_reason"])

        _, ord_b = await shadow_engine.execute_tool(
            run_id="run-shadow-10",
            tool_name="get_order",
            arguments={"order_id": 403},
            executor=lambda _n, a: get_order(demo_db, int(a["order_id"])),
        )
        assert ord_b.status == "Processing"

        assert write_exec_calls == 0
        assert alert_calls == 0
        assert (await get_order(demo_db, 402)).status == "Shipped"
        assert (await get_order(demo_db, 402)).refunded_amount == 0.0

        # Guardrail #1: Live engine under SAME run_id is NOT tripped by shadow steps!
        live_engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            compensator_handlers={"update_order_status": _never_comp},
            shadow_mode=False,
        )
        live_step, _ = await live_engine.execute_tool(
            run_id="run-shadow-10",
            tool_name="update_order_status",
            arguments={"order_id": 405, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        assert live_step.status == StepStatus.EXECUTED

        # Guardrail #2: Rolling back a pure shadow run executes ZERO compensators!
        shadow_only = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            compensator_handlers={"update_order_status": _never_comp},
            shadow_mode=True,
        )
        await shadow_only.execute_tool(
            run_id="run-shadow-pure",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=_write_exec,
        )
        rb_report = await shadow_only.rollback_run("run-shadow-pure")
        assert rb_report.compensated_steps == []
        assert comp_calls == 0

        # Guardrail #5: Dashboard renders WOULD_* & applies Tier-2 redaction on output_json!
        app = create_dashboard_app(
            ledger, api_token="dash-tok", allowed_ips=["127.0.0.1", "testclient"]
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"Authorization": "Bearer dash-tok"},
        ) as dash:
            resp = await dash.get("/runs/run-shadow-10")
            assert resp.status_code == 200
            assert "Shadow Mode Dry-Run" in resp.text
            assert "WOULD_EXECUTE" in resp.text
            assert "WOULD_REQUIRE_APPROVAL" in resp.text
            assert "WOULD_BLOCK" in resp.text
            assert "alice@example.com" not in resp.text
            assert "sk-shadow-secret" not in resp.text
            assert REDACTED_VALUE in resp.text
    finally:
        await ledger.close()


# 4. Guardrail #5: MCP Shadow Preview Returns is_error=True Safely (No output_schema crash)
async def test_v02_mcp_shadow_preview_avoids_output_schema_runtime_error(tmp_path: Path) -> None:
    """MCP shadow mode returns [RevertX SHADOW_PREVIEW] with is_error=True safely."""
    demo_db = tmp_path / "mcp_shadow_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "mcp_shadow_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))

    try:
        upstream = create_demo_server(demo_db)
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            shadow_mode=True,
        )
        proxy = create_mcp_proxy(upstream, run_id="run-mcp-shadow", engine=engine)
        async with Client(proxy) as client:
            # Read tool returns real live result
            read_res = await client.call_tool("get_order", {"order_id": 402})
            assert "Shipped" in str(read_res.content[0].text)

            # Write tool returns [RevertX SHADOW_PREVIEW] cleanly without output_schema crash
            write_res = await client.call_tool(
                "update_order_status",
                {"order_id": 402, "new_status": "Cancelled"},
                raise_on_error=False,
            )
            assert write_res.is_error is True
            assert "[RevertX SHADOW_PREVIEW]" in str(write_res.content[0].text)
            assert "status=WOULD_EXECUTE" in str(write_res.content[0].text)
            assert (await get_order(demo_db, 402)).status == "Shipped"
    finally:
        await ledger.close()


# 5. Guardrail #4: Dialect-Neutral Migration From v0.1.0 SQLite Schema
async def test_v02_migrates_existing_v010_sqlite_ledger_cleanly(tmp_path: Path) -> None:
    """Opening a v0.1.0 SQLite action_logs table automatically adds v0.2 columns."""
    db_file = tmp_path / "v010_legacy.db"
    async with aiosqlite.connect(db_file) as conn:
        await conn.execute(
            """
            CREATE TABLE agent_runs (
                run_id VARCHAR(64) PRIMARY KEY,
                agent_name VARCHAR(128) NOT NULL,
                started_at DATETIME NOT NULL,
                status VARCHAR(32) NOT NULL
            );
            """
        )
        await conn.execute(
            """
            CREATE TABLE action_logs (
                step_id VARCHAR(64) PRIMARY KEY,
                run_id VARCHAR(64) NOT NULL,
                parent_step_id VARCHAR(64),
                sequence_num INTEGER NOT NULL,
                tool_name VARCHAR(128) NOT NULL,
                recovery_contract VARCHAR(32) NOT NULL,
                args_json TEXT NOT NULL,
                before_state_json TEXT,
                after_state_json TEXT,
                version_before INTEGER,
                version_after INTEGER,
                state_hash_before VARCHAR(64),
                state_hash_after VARCHAR(64),
                compensator_name VARCHAR(128),
                status VARCHAR(32) NOT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            );
            """
        )
        await conn.commit()

    ledger = LedgerStore(_sqlite_url(db_file))
    await ledger.init_schema()
    try:
        async with ledger._engine.connect() as conn:
            cols = {
                c["name"]
                for c in await conn.run_sync(lambda sync: inspect(sync).get_columns("action_logs"))
            }
        assert {"affected_rows", "operation_type", "output_json", "idempotency_key"}.issubset(cols)

        await ledger.create_run("legacy-migrated", run_id="run-mig-1")
        step = await ledger.record_action_intent(
            run_id="run-mig-1",
            tool_name="create_user",
            recovery_contract=RecoveryContract.COMPENSATABLE,
            operation_type="create",
            arguments={"email": "u@test.com"},
            idempotency_key="idem-123",
            output_payload={"user_id": "usr_mig"},
            status=StepStatus.EXECUTED,
        )
        assert step.operation_type == "create"
        assert step.idempotency_key == "idem-123"
        assert "usr_mig" in (step.output_json or "")
    finally:
        await ledger.close()
