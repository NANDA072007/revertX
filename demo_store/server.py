"""FastMCP upstream server exposing demo_store e-commerce tools."""

from __future__ import annotations

from pathlib import Path

from fastmcp import FastMCP

from demo_store.db import init_demo_db
from demo_store.tools import (
    DeleteOrdersResult,
    OrderRecord,
    OrderUpdateResult,
    RefundResult,
    delete_orders,
    get_order,
    issue_refund,
    list_orders,
    update_order_status,
)
from revertx.core.config import get_settings


def create_demo_server(db_path: Path | None = None) -> FastMCP:
    """Build a FastMCP server bound to the given SQLite demo database."""
    target_db = db_path or get_settings().demo_db_path
    mcp = FastMCP(name="demo-store")

    @mcp.tool(name="get_order")
    async def tool_get_order(order_id: int) -> OrderRecord:
        """Fetch an order record by order_id."""
        await init_demo_db(target_db)
        return await get_order(target_db, order_id)

    @mcp.tool(name="list_orders")
    async def tool_list_orders() -> list[OrderRecord]:
        """List all orders in the demo store."""
        await init_demo_db(target_db)
        return await list_orders(target_db)

    @mcp.tool(name="update_order_status")
    async def tool_update_order_status(order_id: int, new_status: str) -> OrderUpdateResult:
        """Update the status of an order (reversible operation)."""
        await init_demo_db(target_db)
        return await update_order_status(target_db, order_id, new_status)

    @mcp.tool(name="issue_refund")
    async def tool_issue_refund(order_id: int, amount: float) -> RefundResult:
        """Issue a financial refund for an order (irreversible payout)."""
        await init_demo_db(target_db)
        return await issue_refund(target_db, order_id, amount)

    @mcp.tool(name="delete_orders")
    async def tool_delete_orders(order_ids: list[int]) -> DeleteOrdersResult:
        """Delete one or more orders by ID."""
        await init_demo_db(target_db)
        return await delete_orders(target_db, order_ids)

    return mcp


def main() -> None:
    """Run the demo-store MCP server over stdio."""
    server = create_demo_server()
    server.run()


if __name__ == "__main__":
    main()
