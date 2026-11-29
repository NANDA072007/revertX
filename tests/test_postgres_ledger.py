"""Tests for Milestone 6 PostgreSQL/Supabase ledger readiness and deployment configs."""

from __future__ import annotations

from pathlib import Path

import asyncpg
import yaml

from revertx.core.ledger import LedgerStore, _normalize_async_db_url, render_postgres_ddl


def test_asyncpg_installed_and_postgres_url_normalization() -> None:
    """Verify asyncpg driver is installed and postgres:// URLs normalize to asyncpg."""
    assert asyncpg is not None
    assert (
        _normalize_async_db_url("postgres://user:pass@localhost:5432/db")
        == "postgresql+asyncpg://user:pass@localhost:5432/db"
    )
    assert (
        _normalize_async_db_url("postgresql://user:pass@localhost:5432/db")
        == "postgresql+asyncpg://user:pass@localhost:5432/db"
    )


def test_render_postgres_ddl_contains_all_four_tables_and_occ_columns() -> None:
    """Verify PostgreSQL DDL compiles cleanly for all 4 core tables and security columns."""
    ddl = render_postgres_ddl()
    for table in ("agent_runs", "action_logs", "approval_requests", "rollback_logs"):
        assert f"CREATE TABLE {table}" in ddl
    for col in (
        "recovery_contract",
        "version_before",
        "version_after",
        "state_hash_before",
        "state_hash_after",
        "action_hash",
        "used_at",
        "idempotency_key",
        "affected_rows",
    ):
        assert col in ddl


def test_docker_compose_and_ci_yaml_valid() -> None:
    """Verify docker-compose.yml and .github/workflows/ci.yml are valid structured YAML."""
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    assert "postgres" in compose["services"]
    assert "revertx-gateway" in compose["services"]
    assert "revertx-dashboard" in compose["services"]

    ci = yaml.safe_load(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert "verify" in ci["jobs"]
    assert Path("Dockerfile").is_file()
    assert Path("LICENSE").is_file()
    assert Path("CONTRIBUTING.md").is_file()
    assert Path("SECURITY.md").is_file()


async def test_postgres_asyncpg_engine_construction() -> None:
    """Verify LedgerStore constructs an asyncpg PostgreSQL engine cleanly."""
    ledger = LedgerStore("postgres://revertx:secret@localhost:5432/revertx_ledger")
    try:
        assert ledger._engine.dialect.name == "postgresql"
        assert ledger._engine.dialect.driver == "asyncpg"
    finally:
        await ledger.close()
