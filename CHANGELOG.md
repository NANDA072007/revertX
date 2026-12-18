# Changelog

## [0.2.1] - 2026-12-18

### Added
- **Machine-readable shadow output (`--json` / `REVERTX_LOG_FORMAT=json`):** the MCP proxy emits one JSON object per intercepted action on stderr (JSON Lines with `timestamp`, `action`, `decision`, `tool_name`, `args_hash`, `run_id`, `step_id`, plus `error`/`preview` when present) so CI gates can diff shadow-mode decisions. The shadow preview returned to the MCP client is the same JSON object plus the dry-run diff. Human-readable output remains the default. `args_hash` is a sha256 prefix over canonical redacted arguments, so it stays stable across secret rotation.
- **Worked example policies** for GitHub, PostgreSQL, filesystem, Slack, and Jira MCP toolsets under `examples/policies/`, each with per-tool contract rationale in the header and validated by the production loader in CI (unlisted tools still fail closed).
- **Docker Compose quickstart:** documented Postgres + gateway + console stack with TCP healthchecks, `docker compose up --wait`, service/port table, and curl verification; a dedicated CI workflow builds the stack on every push and proves fail-closed behavior (401/403 without a Bearer token) plus authenticated health.
- **Live-PostgreSQL end-to-end suite** (`tests/test_postgres_e2e.py`): schema provisioning, OCC saga lifecycle, row locking, and crash-recovery sweeps against a live PostgreSQL 18 server (opt-in via `REVERTX_TEST_PG_URL`).
- **Step-ledger state-machine diagram** and expanded README verification claims, badges, and project links.

### Fixed
- **Compose auth and SSRF passthrough:** the gateway and console now receive `REVERTX_API_TOKEN` / `REVERTX_ALLOWED_IPS` (previously neither was passed through, so both served 403 deny-all even when "running"), and `REVERTX_ALLOW_LOCAL_UPSTREAM` is forwarded so the SSRF guard no longer blocks the default `host.docker.internal` upstream. Fail-closed defaults are unchanged: an empty allowlist still denies all.
- **Docker CI cold-start race:** the compose workflow waits for both ports to accept connections before running fail-closed assertions (previously the check fired before uvicorn bound and died with curl exit 56).

## [0.2.0] - 2026-11-29

### Added
- **Cross-System `CREATE` Sagas:** Support `operation_type: "create"` with `created_id_field` dot-path extraction (`__tool_output__`, `__created_id__`), nullable pre-state for `create` actions, deterministic `idempotency_key` propagation, and `COMPENSATION_FAILED` fail-closed handling when created IDs cannot be resolved.
- **Shadow Mode Dry-Run Simulation (`shadow_mode=True`):** Intercept write tools without mutating downstream systems, recording `WOULD_EXECUTE`, `WOULD_REQUIRE_APPROVAL`, and `WOULD_BLOCK` intents isolated from live circuit-breaker counts and excluded from live rollback eligibility.
- **Dialect-Neutral Schema Upgrades:** Startup additive column migration (`_ensure_action_log_columns`) tested across SQLite and PostgreSQL dialects.
- **Security Hardening:** Timing-safe Telegram webhook secret verification, SSRF DNS resolution + IPv6 unwrapping + IP pinning (`PinnedIPNetworkBackend`), MCP Streamable HTTP loopback binding and `Origin` validation, atomic DB budget reservation (`BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`), and `revertx init` clean-room template scaffolding.

## [0.1.0] - 2026-11-29

### Added
- **Initial Local-First Release:** Local `demo_store` SQLite sandbox, FastMCP proxy (`revertx proxy`), async SQLAlchemy 2.0 append-only ledger (`agent_runs`, `action_logs`, `approval_requests`, `rollback_logs`), OCC versioning + canonical SHA-256 hashing, `policies/policy.yaml` recovery contracts, sliding-window circuit breaker, single-use Telegram approval gate, reverse-DAG compensation engine, Python `@protect` SDK adapter (`RevertXClient`), FastAPI + HTMX Safety Console (`revertx dashboard`), and CLI commands (`init`, `proxy`, `gateway`, `dashboard`, `rollback`, `check-policy`).
