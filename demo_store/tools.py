"""Typed async order-management tools for the local demo e-commerce sandbox."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import aiosqlite
from pydantic import BaseModel, Field

from revertx.core.exceptions import OCCConflictError


class DemoStoreError(ValueError):
    """Raised when an order operation receives invalid input or targets a missing order."""


class OrderRecord(BaseModel):
    """Snapshot representation of a row in the demo orders table."""

    order_id: int
    customer_name: str
    amount: float
    status: str
    refunded_amount: float = 0.0
    version: int = 1
    shipping_note: str = ""
    updated_at: str


class OrderUpdateResult(BaseModel):
    """Outcome of updating an order's status."""

    order_id: int
    previous_status: str
    new_status: str
    version: int
    updated_at: str


class RefundResult(BaseModel):
    """Outcome of issuing a refund against an order."""

    order_id: int
    refund_issued: float
    total_refunded: float
    version: int
    updated_at: str


class DeleteOrdersResult(BaseModel):
    """Outcome of deleting one or more orders."""

    deleted_order_ids: list[int] = Field(default_factory=list)
    deleted_count: int


def _row_to_order(row: aiosqlite.Row) -> OrderRecord:
    return OrderRecord(
        order_id=int(row["order_id"]),
        customer_name=str(row["customer_name"]),
        amount=float(row["amount"]),
        status=str(row["status"]),
        refunded_amount=float(row["refunded_amount"]),
        version=int(row["version"]),
        shipping_note=str(dict(row).get("shipping_note", "")),
        updated_at=str(row["updated_at"]),
    )


async def _open_conn(db_path: Path | str) -> aiosqlite.Connection:
    conn = await aiosqlite.connect(db_path, timeout=5.0)
    await conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = aiosqlite.Row
    return conn


async def get_order(db_path: Path | str, order_id: int) -> OrderRecord:
    """Fetch a single order by ID or raise DemoStoreError if not found."""
    conn = await _open_conn(db_path)
    try:
        async with conn.execute(
            "SELECT order_id, customer_name, amount, status, refunded_amount, "
            "version, shipping_note, updated_at FROM orders WHERE order_id = ?;",
            (order_id,),
        ) as cursor:
            row = await cursor.fetchone()
            if row is None:
                raise DemoStoreError(f"Order #{order_id} does not exist.")
            return _row_to_order(row)
    finally:
        await conn.close()


async def list_orders(db_path: Path | str) -> list[OrderRecord]:
    """Return all orders sorted by order_id."""
    conn = await _open_conn(db_path)
    try:
        async with conn.execute(
            "SELECT order_id, customer_name, amount, status, refunded_amount, "
            "version, shipping_note, updated_at FROM orders ORDER BY order_id ASC;"
        ) as cursor:
            rows = await cursor.fetchall()
            return [_row_to_order(row) for row in rows]
    finally:
        await conn.close()


async def update_order_status(
    db_path: Path | str,
    order_id: int,
    new_status: str,
    *,
    expected_version: int | None = None,
) -> OrderUpdateResult:
    """Atomically update an order's status using SQL WHERE version = expected_version."""
    cleaned_status = new_status.strip()
    if not cleaned_status:
        raise DemoStoreError("new_status must not be empty.")

    now_iso = datetime.now(UTC).isoformat()
    conn = await _open_conn(db_path)
    try:
        await conn.execute("BEGIN IMMEDIATE;")
        async with conn.execute(
            "SELECT status, version FROM orders WHERE order_id = ?;",
            (order_id,),
        ) as cursor:
            row = await cursor.fetchone()
            if row is None:
                await conn.rollback()
                raise DemoStoreError(f"Order #{order_id} does not exist.")
            previous_status = str(row["status"])
            current_version = int(row["version"])
            target_version = expected_version if expected_version is not None else current_version

        cur = await conn.execute(
            "UPDATE orders SET status = ?, version = version + 1, updated_at = ? "
            "WHERE order_id = ? AND version = ?;",
            (cleaned_status, now_iso, order_id, target_version),
        )
        if cur.rowcount == 0:
            await conn.rollback()
            raise OCCConflictError(
                f"Atomic OCC conflict on Order #{order_id}: expected version={target_version}, "
                f"found live version={current_version}."
            )
        await conn.commit()
    finally:
        await conn.close()

    return OrderUpdateResult(
        order_id=order_id,
        previous_status=previous_status,
        new_status=cleaned_status,
        version=target_version + 1,
        updated_at=now_iso,
    )


async def issue_refund(
    db_path: Path | str,
    order_id: int,
    amount: float,
) -> RefundResult:
    """Issue a monetary refund for an order atomically under BEGIN IMMEDIATE."""
    if amount <= 0:
        raise DemoStoreError("Refund amount must be positive.")

    now_iso = datetime.now(UTC).isoformat()
    conn = await _open_conn(db_path)
    try:
        await conn.execute("BEGIN IMMEDIATE;")
        async with conn.execute(
            "SELECT refunded_amount, version FROM orders WHERE order_id = ?;",
            (order_id,),
        ) as cursor:
            row = await cursor.fetchone()
            if row is None:
                await conn.rollback()
                raise DemoStoreError(f"Order #{order_id} does not exist.")
            current_refunded = float(row["refunded_amount"])
            current_version = int(row["version"])
            new_version = current_version + 1

        new_total = current_refunded + float(amount)
        cur = await conn.execute(
            "UPDATE orders SET refunded_amount = ?, version = version + 1, updated_at = ? "
            "WHERE order_id = ? AND version = ?;",
            (new_total, now_iso, order_id, current_version),
        )
        if cur.rowcount == 0:
            await conn.rollback()
            raise OCCConflictError(
                f"Atomic OCC conflict during refund on Order #{order_id}: "
                f"expected version={current_version}."
            )
        await conn.commit()
    finally:
        await conn.close()

    return RefundResult(
        order_id=order_id,
        refund_issued=float(amount),
        total_refunded=new_total,
        version=new_version,
        updated_at=now_iso,
    )


async def delete_orders(
    db_path: Path | str,
    order_ids: list[int],
) -> DeleteOrdersResult:
    """Delete orders matching the provided IDs atomically under BEGIN IMMEDIATE."""
    if not order_ids:
        raise DemoStoreError("order_ids must contain at least one order ID.")

    unique_ids = sorted(set(order_ids))
    placeholders = ", ".join("?" for _ in unique_ids)
    conn = await _open_conn(db_path)
    try:
        await conn.execute("BEGIN IMMEDIATE;")
        async with conn.execute(
            f"SELECT order_id FROM orders WHERE order_id IN ({placeholders});",
            unique_ids,
        ) as cursor:
            existing_ids = [int(row[0]) for row in await cursor.fetchall()]

        if not existing_ids:
            await conn.rollback()
            raise DemoStoreError("None of the specified order_ids exist.")

        existing_placeholders = ", ".join("?" for _ in existing_ids)
        await conn.execute(
            f"DELETE FROM orders WHERE order_id IN ({existing_placeholders});",
            existing_ids,
        )
        await conn.commit()
    finally:
        await conn.close()

    return DeleteOrdersResult(
        deleted_order_ids=existing_ids,
        deleted_count=len(existing_ids),
    )
