"""Integration tests for Milestone 5 FastAPI + HTMX Safety Console."""

from __future__ import annotations

from pathlib import Path

import httpx
from demo_store.db import init_demo_db
from demo_store.snapshots import DemoStoreSnapshotProvider, build_demo_compensators
from demo_store.tools import get_order, update_order_status

from revertx.core.engine import RevertXEngine
from revertx.core.ledger import LedgerStore
from revertx.core.models import RunStatus, StepStatus
from revertx.core.policy import load_policy
from revertx.core.rollback import RollbackEngine
from revertx.dashboard.app import create_dashboard_app


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


async def test_dashboard_overview_detail_1click_undo_and_idempotency(tmp_path: Path) -> None:
    """Verify GET /, GET /partials/runs, GET /runs/{id}, and idempotent POST /undo."""
    demo_db = tmp_path / "dash_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "dash_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    provider = DemoStoreSnapshotProvider(demo_db)
    handlers = build_demo_compensators(demo_db)

    try:
        engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            policy=policy,
            compensator_handlers=handlers,
        )
        await engine.execute_tool(
            run_id="run-dash-1",
            agent_name="demo-ops-agent",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        assert (await get_order(demo_db, 402)).status == "Cancelled"

        rb_engine = RollbackEngine(
            ledger, snapshot_provider=provider, compensators=handlers, policy=policy
        )
        app = create_dashboard_app(
            ledger,
            rollback_engine=rb_engine,
            api_token="dash-test-token",
            allowed_ips=["127.0.0.1", "testclient"],
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"Authorization": "Bearer dash-test-token"},
        ) as client:
            index_resp = await client.get("/")
            assert index_resp.status_code == 200
            assert "run-dash-1" in index_resp.text
            assert "demo-ops-agent" in index_resp.text

            partial_resp = await client.get("/partials/runs")
            assert partial_resp.status_code == 200
            assert "run-dash-1" in partial_resp.text

            detail_resp = await client.get("/runs/run-dash-1")
            assert detail_resp.status_code == 200
            assert "compensatable" in detail_resp.text
            assert "Undo Run" in detail_resp.text
            assert "Shipped" in detail_resp.text
            assert "Cancelled" in detail_resp.text

            # 404 on unknown run
            missing_resp = await client.get("/runs/does-not-exist")
            assert missing_resp.status_code == 404

            # 1-click Undo via HTMX
            undo_resp = await client.post(
                "/runs/run-dash-1/undo",
                headers={"HX-Request": "true"},
            )
            assert undo_resp.status_code == 200
            assert "ROLLED_BACK" in undo_resp.text
            assert "COMPENSATED" in undo_resp.text
            assert (await get_order(demo_db, 402)).status == "Shipped"

            # Double-click Undo is idempotent (no double-apply error)
            undo_again = await client.post(
                "/runs/run-dash-1/undo",
                headers={"HX-Request": "true"},
            )
            assert undo_again.status_code == 200
            assert "ROLLED_BACK" in undo_again.text
    finally:
        await ledger.close()


async def test_dashboard_renders_rollback_conflict_and_lifespan_sweep(tmp_path: Path) -> None:
    """Verify ROLLBACK_CONFLICT banner renders cleanly and startup lifespan sweeps runs."""
    demo_db = tmp_path / "conflict_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "conflict_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    provider = DemoStoreSnapshotProvider(demo_db)
    handlers = build_demo_compensators(demo_db)

    try:
        engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            policy=policy,
            compensator_handlers=handlers,
        )
        # Run 1: external edit causes ROLLBACK_CONFLICT via dashboard Undo
        await engine.execute_tool(
            run_id="run-conflict-ui",
            tool_name="update_order_status",
            arguments={"order_id": 402, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await update_order_status(demo_db, 402, "OnHold")

        # Run 2: stranded COMPENSATING run recovered automatically on lifespan startup
        step_stranded, _ = await engine.execute_tool(
            run_id="run-lifespan-sweep",
            tool_name="update_order_status",
            arguments={"order_id": 403, "new_status": "Cancelled"},
            executor=lambda _n, a: update_order_status(
                demo_db, int(a["order_id"]), str(a["new_status"])
            ),
        )
        await ledger.transition_step_status(step_stranded.step_id, StepStatus.COMPENSATING)
        await ledger.update_run_status("run-lifespan-sweep", RunStatus.COMPENSATING)

        rb_engine = RollbackEngine(
            ledger, snapshot_provider=provider, compensators=handlers, policy=policy
        )
        app = create_dashboard_app(
            ledger,
            rollback_engine=rb_engine,
            api_token="dash-test-token",
            allowed_ips=["127.0.0.1", "testclient"],
        )

        # Trigger FastAPI lifespan startup explicitly + HTTP calls
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"Authorization": "Bearer dash-test-token"},
            ) as client,
        ):
            # Stranded run was recovered during lifespan startup
            assert (await get_order(demo_db, 403)).status == "Processing"
            swept_run = await ledger.get_run("run-lifespan-sweep")
            assert swept_run is not None and swept_run.status == RunStatus.ROLLED_BACK

            # Trigger conflict via 1-click Undo
            conflict_resp = await client.post("/runs/run-conflict-ui/undo")
            assert conflict_resp.status_code == 200
            assert "ROLLBACK_CONFLICT Detected" in conflict_resp.text
            assert (await get_order(demo_db, 402)).status == "OnHold"
    finally:
        await ledger.close()
