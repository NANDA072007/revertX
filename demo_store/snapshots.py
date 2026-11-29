"""Decoupled snapshot provider and recovery contracts for demo_store."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from demo_store.db import init_demo_db
from demo_store.tools import DemoStoreError, get_order, list_orders, update_order_status
from revertx.core.models import RecoveryContract, SnapshotData
from revertx.core.rollback import CompensatorHandler

DEMO_TOOL_CONTRACTS: dict[str, RecoveryContract] = {
    "get_order": RecoveryContract.READ_ONLY,
    "list_orders": RecoveryContract.READ_ONLY,
    "update_order_status": RecoveryContract.COMPENSATABLE,
    "issue_refund": RecoveryContract.IRREVERSIBLE,
    "delete_orders": RecoveryContract.UNSUPPORTED,
}

DEMO_COMPENSATORS: dict[str, str] = {
    "update_order_status": "update_order_status",
}


class DemoStoreSnapshotProvider:
    """Captures pre/post order state and OCC version from demo_store SQLite."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)

    async def capture(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        phase: Literal["before", "after"] = "before",
    ) -> SnapshotData:
        """Capture state and OCC version for a demo_store tool call."""
        await init_demo_db(self._db_path)

        if tool_name in ("get_order", "list_orders"):
            return SnapshotData(affected_rows=0)

        if tool_name in ("update_order_status", "issue_refund"):
            raw_order_id = arguments.get("order_id")
            if raw_order_id is None:
                raise DemoStoreError(f"Missing required 'order_id' for {tool_name}.")
            order = await get_order(self._db_path, int(raw_order_id))
            return SnapshotData(
                target_resource=f"order:{order.order_id}",
                state=order.model_dump(),
                version=order.version,
                affected_rows=1,
            )

        if tool_name == "delete_orders":
            raw_ids = arguments.get("order_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                raise DemoStoreError("Missing or empty 'order_ids' for delete_orders.")
            target_ids = {int(oid) for oid in raw_ids}
            matched = [o for o in await list_orders(self._db_path) if o.order_id in target_ids]
            if phase == "before" and not matched:
                raise DemoStoreError("None of the specified order_ids exist.")
            return SnapshotData(
                target_resource=f"orders:{','.join(str(i) for i in sorted(target_ids))}",
                state={"orders": [o.model_dump() for o in matched]},
                version=None,
                affected_rows=len(matched),
            )

        raise DemoStoreError(f"Unsupported snapshot target for tool '{tool_name}'.")


def build_demo_compensators(db_path: Path | str) -> dict[str, CompensatorHandler]:
    """Create typed compensator handlers for reversible/compensatable demo_store tools."""
    resolved_path = Path(db_path)

    async def _compensate_order_status(
        arguments: dict[str, Any],
        before_state: dict[str, Any],
    ) -> None:
        order_id = int(before_state["order_id"])
        previous_status = str(before_state["status"])
        expected_version = (
            int(arguments["__expected_version__"])
            if arguments.get("__expected_version__") is not None
            else None
        )
        await update_order_status(
            resolved_path,
            order_id,
            previous_status,
            expected_version=expected_version,
        )

    return {"update_order_status": _compensate_order_status}
