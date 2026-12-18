"""Machine-readable JSON Lines shadow output for CI gates (issue #4)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from demo_store.db import init_demo_db
from demo_store.server import create_demo_server
from demo_store.snapshots import DemoStoreSnapshotProvider
from demo_store.tools import get_order
from fastmcp import Client

from revertx import cli
from revertx.adapters.mcp_proxy import create_mcp_proxy
from revertx.core.engine import RevertXEngine
from revertx.core.ledger import LedgerStore
from revertx.core.policy import load_policy

_REQUIRED_KEYS = {"action", "decision", "tool_name", "args_hash", "run_id", "timestamp"}


def _sqlite_url(db_path: Path) -> str:
    return f"sqlite+aiosqlite:///{db_path.as_posix()}"


async def test_shadow_proxy_json_lines_one_object_per_action(tmp_path: Path) -> None:
    """json_output=True emits one JSON object per intercepted action with CI fields."""
    demo_db = tmp_path / "json_shadow_demo.db"
    await init_demo_db(demo_db)
    ledger = LedgerStore(_sqlite_url(tmp_path / "json_shadow_ledger.db"))
    await ledger.init_schema()
    policy = load_policy(Path("policies/policy.yaml"))
    emitted: list[str] = []
    try:
        upstream = create_demo_server(demo_db)
        engine = RevertXEngine(
            ledger,
            snapshot_provider=DemoStoreSnapshotProvider(demo_db),
            policy=policy,
            shadow_mode=True,
        )
        proxy = create_mcp_proxy(
            upstream,
            run_id="run-json-shadow",
            engine=engine,
            json_output=True,
            printer=emitted.append,
        )
        async with Client(proxy) as client:
            await client.call_tool("get_order", {"order_id": 402})
            # Two identical writes with DIFFERENT secrets: the redacted args_hash
            # must stay stable so CI diffs do not churn when credentials rotate.
            write_a = await client.call_tool(
                "update_order_status",
                {"order_id": 402, "new_status": "Cancelled", "api_key": "sk-secret-a"},
                raise_on_error=False,
            )
            write_b = await client.call_tool(
                "update_order_status",
                {"order_id": 402, "new_status": "Cancelled", "api_key": "sk-secret-b"},
                raise_on_error=False,
            )

        # Exactly one JSON object per intercepted action; no human-readable lines.
        assert len(emitted) == 3, f"expected 3 records, got: {emitted}"
        records = [json.loads(line) for line in emitted]
        for line, rec in zip(emitted, records, strict=True):
            assert not line.startswith("[RevertX]"), f"human-readable line leaked: {line}"
            assert rec.keys() >= _REQUIRED_KEYS, f"missing CI fields: {rec}"
            assert rec["action"] == "tools/call"
            assert rec["run_id"] == "run-json-shadow"
            assert re.fullmatch(r"[0-9a-f]{16}", rec["args_hash"]), rec["args_hash"]
            # Raw arguments (including secrets) never appear in the stream.
            assert "sk-secret-a" not in line and "sk-secret-b" not in line

        decisions = [rec["decision"] for rec in records]
        # Live read passes through in shadow mode; both writes are dry-run previews.
        assert decisions == ["SUCCESS", "WOULD_EXECUTE", "WOULD_EXECUTE"]
        assert [rec["tool_name"] for rec in records] == [
            "get_order",
            "update_order_status",
            "update_order_status",
        ]
        # Redaction makes the hash depend on the argument shape, not the secret.
        assert records[1]["args_hash"] == records[2]["args_hash"]
        assert records[0]["args_hash"] != records[1]["args_hash"]

        # The shadow preview returned to the MCP client is JSON as well.
        assert write_a.is_error is True
        preview = json.loads(str(write_a.content[0].text))
        assert preview["decision"] == "WOULD_EXECUTE"
        assert preview["tool_name"] == "update_order_status"
        assert preview["run_id"] == "run-json-shadow"
        assert "sk-secret-a" not in str(write_a.content[0].text)
        # Distinct step_id per call keeps the two records diffable.
        assert str(write_b.content[0].text) != str(write_a.content[0].text)

        # Shadow mode still performed zero live writes.
        assert (await get_order(demo_db, 402)).status == "Shipped"
    finally:
        await ledger.close()


def test_proxy_json_flag_and_env_var_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    """`revertx proxy --help` documents --json and the REVERTX_LOG_FORMAT fallback."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["proxy", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--json" in out
    assert "REVERTX_LOG_FORMAT" in out
