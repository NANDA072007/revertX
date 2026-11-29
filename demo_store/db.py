"""Async SQLite sandbox database and deterministic seed data for demo_store."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import aiosqlite

SEED_ORDERS: tuple[tuple[int, str, float, str, float], ...] = (
    (401, "Aarav Sharma", 850.0, "Delivered", 0.0),
    (402, "Priya Nair", 1500.0, "Shipped", 0.0),
    (403, "Rohan Verma", 3200.0, "Processing", 0.0),
    (404, "Ananya Iyer", 499.0, "Delivered", 0.0),
    (405, "Vikram Patel", 2100.0, "Shipped", 0.0),
)

_CREATE_ORDERS_SQL = """
CREATE TABLE IF NOT EXISTS orders (
    order_id INTEGER PRIMARY KEY,
    customer_name TEXT NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL,
    refunded_amount REAL NOT NULL DEFAULT 0.0,
    version INTEGER NOT NULL DEFAULT 1,
    shipping_note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
"""


async def _ensure_order_columns(conn: aiosqlite.Connection) -> None:
    async with conn.execute("PRAGMA table_info(orders);") as cursor:
        columns = {str(row[1]) for row in await cursor.fetchall()}
    if "version" not in columns:
        await conn.execute("ALTER TABLE orders ADD COLUMN version INTEGER NOT NULL DEFAULT 1;")
    if "shipping_note" not in columns:
        await conn.execute(
            "ALTER TABLE orders ADD COLUMN shipping_note TEXT NOT NULL DEFAULT '';"
        )


async def init_demo_db(db_path: Path | str, *, reset: bool = False) -> Path:
    """Create the demo orders table and seed 5 deterministic orders if empty."""
    resolved = Path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)

    async with aiosqlite.connect(resolved, timeout=5.0) as conn:
        await conn.execute("PRAGMA journal_mode=WAL;")
        await conn.execute("PRAGMA busy_timeout=5000;")
        if reset:
            await conn.execute("DROP TABLE IF EXISTS orders;")
        await conn.execute(_CREATE_ORDERS_SQL)
        await _ensure_order_columns(conn)

        async with conn.execute("SELECT COUNT(*) FROM orders;") as cursor:
            row = await cursor.fetchone()
            existing_count = int(row[0]) if row is not None else 0

        if existing_count == 0:
            now_iso = datetime.now(UTC).isoformat()
            await conn.executemany(
                """
                INSERT INTO orders (
                    order_id, customer_name, amount, status, refunded_amount, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                [
                    (order_id, name, amount, status, refunded, now_iso)
                    for order_id, name, amount, status, refunded in SEED_ORDERS
                ],
            )
        await conn.commit()

    return resolved
