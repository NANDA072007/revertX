"""Unit tests for the local demo_store SQLite sandbox."""

from __future__ import annotations

from pathlib import Path

import pytest
from demo_store.db import init_demo_db
from demo_store.tools import (
    DemoStoreError,
    delete_orders,
    get_order,
    issue_refund,
    list_orders,
    update_order_status,
)


async def test_init_demo_db_seeds_five_orders_and_order_402(tmp_path: Path) -> None:
    """Verify deterministic seeding creates 5 orders including Order #402."""
    db_path = tmp_path / "demo.db"
    await init_demo_db(db_path)

    orders = await list_orders(db_path)
    assert len(orders) == 5

    order_402 = await get_order(db_path, 402)
    assert order_402.customer_name == "Priya Nair"
    assert order_402.amount == 1500.0
    assert order_402.status == "Shipped"
    assert order_402.refunded_amount == 0.0


async def test_update_status_and_issue_refund_happy_path(tmp_path: Path) -> None:
    """Verify status update and refund mutations persist cleanly."""
    db_path = tmp_path / "demo.db"
    await init_demo_db(db_path)

    update_res = await update_order_status(db_path, 402, "Cancelled")
    assert update_res.previous_status == "Shipped"
    assert update_res.new_status == "Cancelled"
    assert update_res.version == 2

    refund_res = await issue_refund(db_path, 402, 1500.0)
    assert refund_res.refund_issued == 1500.0
    assert refund_res.total_refunded == 1500.0
    assert refund_res.version == 3

    refetched = await get_order(db_path, 402)
    assert refetched.status == "Cancelled"
    assert refetched.refunded_amount == 1500.0
    assert refetched.version == 3


async def test_delete_orders_happy_path(tmp_path: Path) -> None:
    """Verify delete_orders removes specified order IDs."""
    db_path = tmp_path / "demo.db"
    await init_demo_db(db_path)

    result = await delete_orders(db_path, [404, 405])
    assert result.deleted_count == 2
    assert result.deleted_order_ids == [404, 405]
    assert len(await list_orders(db_path)) == 3


async def test_demo_store_failure_paths(tmp_path: Path) -> None:
    """Verify invalid IDs, empty status, non-positive refunds, and empty deletes raise errors."""
    db_path = tmp_path / "demo.db"
    await init_demo_db(db_path)

    with pytest.raises(DemoStoreError, match="does not exist"):
        await get_order(db_path, 999)

    with pytest.raises(DemoStoreError, match="must not be empty"):
        await update_order_status(db_path, 402, "   ")

    with pytest.raises(DemoStoreError, match="does not exist"):
        await update_order_status(db_path, 999, "Cancelled")

    with pytest.raises(DemoStoreError, match="must be positive"):
        await issue_refund(db_path, 402, -50.0)

    with pytest.raises(DemoStoreError, match="does not exist"):
        await issue_refund(db_path, 999, 100.0)

    with pytest.raises(DemoStoreError, match="at least one"):
        await delete_orders(db_path, [])
