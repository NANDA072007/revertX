"""Integration tests for the Milestone 1 FastMCP pass-through proxy."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.tools import get_order
from fastmcp import Client
from fastmcp.exceptions import ToolError

from revertx.adapters.mcp_proxy import InterceptedToolCall, create_mcp_proxy
from revertx.core.config import RevertXSettings
from revertx.core.exceptions import (
    ApprovalTimeoutError,
    PolicyViolationError,
    RevertXError,
    RollbackError,
    SnapshotCaptureError,
)


def test_core_config_and_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify settings load from env and explicit domain exceptions retain IDs."""
    monkeypatch.setenv("REVERTX_APPROVAL_TIMEOUT_SECONDS", "45")
    settings = RevertXSettings()
    assert settings.approval_timeout_seconds == 45

    for exc_cls in (
        PolicyViolationError,
        SnapshotCaptureError,
        ApprovalTimeoutError,
        RollbackError,
    ):
        err = exc_cls("boom", run_id="run-1", step_id="step-2")
        assert isinstance(err, RevertXError)
        assert err.run_id == "run-1"
        assert err.step_id == "step-2"


async def test_mcp_proxy_forwards_and_logs_tool_calls(tmp_path: Path) -> None:
    """Verify proxy lists upstream tools, logs interceptions, and forwards mutations."""
    db_path = tmp_path / "proxy_demo.db"
    await init_demo_db(db_path)

    events: list[InterceptedToolCall] = []
    printed: list[str] = []
    upstream = create_demo_server(db_path)
    proxy = create_mcp_proxy(
        upstream,
        run_id="run-test-001",
        events=events,
        printer=printed.append,
    )

    async with Client(proxy) as client:
        tools = await client.list_tools()
        tool_names = {tool.name for tool in tools}
        assert {
            "get_order",
            "list_orders",
            "update_order_status",
            "issue_refund",
            "delete_orders",
        }.issubset(tool_names)

        await client.call_tool("get_order", {"order_id": 402})
        await client.call_tool(
            "update_order_status",
            {"order_id": 402, "new_status": "Cancelled"},
        )

    assert len(events) == 2
    assert [e.tool_name for e in events] == ["get_order", "update_order_status"]
    assert all(e.run_id == "run-test-001" for e in events)
    assert all(e.outcome == "SUCCESS" for e in events)
    assert len({e.step_id for e in events}) == 2
    assert any("INTERCEPT run_id=run-test-001" in line for line in printed)

    updated = await get_order(db_path, 402)
    assert updated.status == "Cancelled"


async def test_mcp_proxy_logs_failed_and_unknown_tool_calls(tmp_path: Path) -> None:
    """Verify proxy records ERROR outcome and surfaces ToolError cleanly on failures."""
    db_path = tmp_path / "proxy_fail.db"
    await init_demo_db(db_path)

    events: list[InterceptedToolCall] = []
    upstream = create_demo_server(db_path)
    proxy = create_mcp_proxy(upstream, run_id="run-fail-001", events=events)

    async with Client(proxy) as client:
        with pytest.raises(ToolError):
            await client.call_tool("get_order", {"order_id": 9999})

        with pytest.raises(ToolError):
            await client.call_tool("non_existent_tool", {})

    assert len(events) == 2
    assert all(e.outcome == "ERROR" for e in events)
    assert all(e.error_detail for e in events)


def test_cli_demo_proxy_resolves_demo_store(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify revertx proxy --target demo imports demo_store without repo root in sys.path."""
    from revertx import cli

    repo_root = str(Path(__file__).resolve().parents[1])
    filtered_path = [p for p in sys.path if str(Path(p).resolve()) != repo_root]
    monkeypatch.setattr(sys, "path", filtered_path)

    upstream, provider, contracts, compensators, handlers = cli._load_demo_runtime(
        tmp_path / "demo.db"
    )
    assert upstream.name == "demo-store"
    assert provider is not None
    assert "update_order_status" in contracts
    assert "update_order_status" in compensators
    assert "update_order_status" in handlers
