# Changelog

## [0.2.0] - 2026-11-29

### Added
- **Cross-System `CREATE` Sagas:** Support `operation_type: "create"` with `created_id_field` dot-path extraction (`__tool_output__`, `__created_id__`), nullable pre-state for `create` actions, deterministic `idempotency_key` propagation, and `COMPENSATION_FAILED` fail-closed handling when created IDs cannot be resolved.
- **Shadow Mode Dry-Run Simulation (`shadow_mode=True`):** Intercept write tools without mutating downstream systems, recording `WOULD_EXECUTE`, `WOULD_REQUIRE_APPROVAL`, and `WOULD_BLOCK` intents isolated from live circuit-breaker counts and excluded from live rollback eligibility.
- **Dialect-Neutral Schema Upgrades:** Startup additive column migration (`_ensure_action_log_columns`) tested across SQLite and PostgreSQL dialects.
- **Security Hardening:** Timing-safe Telegram webhook secret verification, SSRF DNS resolution + IPv6 unwrapping + IP pinning (`PinnedIPNetworkBackend`), MCP Streamable HTTP loopback binding and `Origin` validation, atomic DB budget reservation (`BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`), and `revertx init` clean-room template scaffolding.

## [0.1.0] - 2026-11-29

### Added
- **Initial Local-First Release:** Local `demo_store` SQLite sandbox, FastMCP proxy (`revertx proxy`), async SQLAlchemy 2.0 append-only ledger (`agent_runs`, `action_logs`, `approval_requests`, `rollback_logs`), OCC versioning + canonical SHA-256 hashing, `policies/policy.yaml` recovery contracts, sliding-window circuit breaker, single-use Telegram approval gate, reverse-DAG compensation engine, Python `@protect` SDK adapter (`RevertXClient`), FastAPI + HTMX Safety Console (`revertx dashboard`), and CLI commands (`init`, `proxy`, `gateway`, `dashboard`, `rollback`, `check-policy`).
