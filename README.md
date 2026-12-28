<!-- mcp-name: io.github.NANDA072007/revertx -->

# RevertX

[![PyPI version](https://img.shields.io/pypi/v/revertx)](https://pypi.org/project/revertx/)
[![PyPI downloads](https://img.shields.io/pypi/dm/revertx?logo=pypi&logoColor=white)](https://pypi.org/project/revertx/)
[![CI](https://github.com/NANDA072007/revertX/actions/workflows/ci.yml/badge.svg)](https://github.com/NANDA072007/revertX/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-95%20passing-brightgreen.svg)](#verification)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Your AI agent just dropped your production table. RevertX puts it back — one command.**

An agent with write access doesn't ask permission and doesn't keep receipts. RevertX
sits between the agent and your database/API and makes every write **reversible**:

- **Snapshots before every write** — pre-state captured outside the model's context,
  so what happened is on the ledger, not in the model's word.
- **One-command rollback** — undo a single step or a whole run; OCC guards against
  clobbering edits made after the write.
- **Fail-closed policy** — tools the policy doesn't classify are blocked, not guessed.

Works with **MCP clients** (Claude Code, LangGraph, CrewAI, custom Python), **SQLite
and PostgreSQL**, and ships as a proxy, a Python SDK, or an HTTP gateway.

**[Proof, not promises → 3 real sessions with exact rollback output](docs/beta-report.md)**
(live write undone, shadow-mode CI gate, policy block — all captured from the shipped proxy).

```bash
pip install revertx        # or: uvx revertx
revertx init               # scaffold policies/policy.yaml
revertx proxy --target demo    # run against the built-in demo store
```

Full quickstart (uv, shadow mode, dashboard) below → [Quickstart](#quickstart-uv--uvx).

## "But I already have git / Docker snapshots"

Fair — and they solve **file** damage. RevertX covers what they don't:

| | git / Docker snapshot | RevertX |
|---|---|---|
| Agent `rm -rf`s your repo | ✅ restores files | — (files are git's job) |
| Agent writes bad rows / drops a table | ⚠️ whole-restore, loses later work | ✅ per-step undo, live-state checked |
| Agent calls an external API (refund, delete) | ❌ nothing to restore | ✅ policy gate + compensating action |
| "What exactly did the agent change?" | ⚠️ diff after the fact | ✅ step ledger recorded during the run |
| Unlisted tool the agent invents | ❌ runs | ✅ blocked (fail-closed) |

## Why RevertX exists

An AI agent with write access doesn't ask permission — and it doesn't keep receipts.
Prompts can ask a model to be careful; they cannot guarantee it.

RevertX makes agent writes **deterministic, policy-checked, and reversible**: pre-state
snapshots taken *outside* the model's context, fail-closed tool classification,
concurrency-safe rollback, and crash-safe recovery — no second LLM guessing whether
the first one "hallucinated."

> **Release Status (`v0.2.0`):** **SQLite verified locally; PostgreSQL validated end-to-end against a live server; multi-node cluster beta.**
>
> **Verified scope:** All 95 automated unit, integration, adversarial security, and OS `kill -9` crash-recovery tests pass against local WAL-mode SQLite (`aiosqlite`), alongside FastMCP, FastAPI/HTMX, and clean-room wheel installation — plus 5 opt-in end-to-end tests that run the full ledger runtime (raw DDL provisioning, OCC saga lifecycle, atomic rollback locks, `SELECT ... FOR UPDATE` run serialization, and crash-recovery sweeps) against a **live PostgreSQL 18 server** (`tests/test_postgres_e2e.py`, enabled via `REVERTX_TEST_PG_URL`).
> **PostgreSQL / live-cluster scope:** Single-server end-to-end execution is validated (schema provisioning, OCC snapshots, row locking, FK-enforced rollback logs, and `recover_stranded_compensations()` all pass on a real server). **Multi-node cluster behavior (replication lag, failover, connection-pool churn) has not been run yet** and should be validated in staging before production rollout.

RevertX sits strictly in the execution path between autonomous AI agents (MCP clients, LangGraph, CrewAI, or custom Python scripts) and live databases or external APIs:

```text
AI Agent  ──▶  RevertX Safety Proxy  ──▶  Database / External API
                 ├─ Pre-State & OCC Snapshots (outside agent context)
                 ├─ 4-State Recovery Contracts & Policy Preconditions
                 ├─ Durable Sliding-Window Blast-Radius Breaker
                 ├─ Cryptographically Bound Telegram Approval Gate
                 └─ Idempotent Reverse-DAG Compensating Rollback
```

RevertX does **not** guess whether an LLM "hallucinated." It enforces **deterministic policy thresholds**, **business-record preconditions**, **Optimistic Concurrency Control (OCC)**, and **durable crash-safe Saga recovery**.

---

## Core Architecture Guarantees (`v0.2.0`)

1. **Explicit 4-State Recovery Contracts (`policies/policy.yaml`):** Every tool is classified as `read_only`, `transactional`, `compensatable`, `irreversible`, or `unsupported` with `operation_type` (`create` | `update` | `delete`), optional dot-path `created_id_field` extraction for cross-system `CREATE` sagas, and optional `verification.required: true` readback confirmation after compensation. Unclassified write tools fail closed.
2. **Shadow Mode Dry-Run (`--mode shadow` / `REVERTX_SHADOW_MODE`):** Executes `read_only` tools against live data while intercepting mutations after policy and isolated blast-radius checks into `WOULD_EXECUTE`, `WOULD_REQUIRE_APPROVAL`, or `WOULD_BLOCK` diff previews without touching external systems. Add `--json` (or set `REVERTX_LOG_FORMAT=json`) to emit one JSON object per intercepted action on stderr — JSON Lines with `timestamp`, `action`, `decision`, `tool_name`, `args_hash`, `run_id`, `step_id` — for CI gates.
3. **Optimistic Concurrency Control (OCC):** Captures `version_before` / `version_after` (falling back to canonical SHA-256 `state_hash` when integer versions are unavailable). Before rolling back, RevertX checks live state—if an external actor modified the record, it halts immediately as `ROLLBACK_CONFLICT` instead of silently overwriting newer data.
4. **Durable Compensation State Machine & Crash Recovery:** Persists step states (`PENDING → EXECUTING → EXECUTED → COMPENSATION_PENDING → COMPENSATING → COMPENSATED / COMPENSATION_FAILED / ROLLBACK_CONFLICT`) in an isolated SQLite/PostgreSQL ledger and runs automatic startup recovery sweeps (`recover_stranded_compensations()`).
5. **Cryptographically Bound Single-Use Approvals & Two-Tier Redaction:** Computes `action_hash = sha256(canonical_json(tool_name, args, target_resource))` with hard `expires_at`, actor/chat allowlists, webhook secret checks, and atomic single-use consumption. Recursively redacts secrets before ledger persistence while also masking PII (`email`, `phone`, `ssn`) across Telegram prompts and dashboard views.
6. **Atomic Ledger-Backed Circuit Breaker & Transport Hardening:** Enforces sliding-window write velocity, row count, and cumulative per-run (`max_amount_per_run`) budgets atomically per run lock, alongside DNS-pinned SSRF protection, Streamable HTTP `Origin` checks, and explicit `REVERTX_TRUSTED_PROXIES` IP resolution.

---

## Step ledger state machine

The diagram shows step states. The startup sweep selects stranded runs and
calls `rollback_run()` again. Within such a run, eligible steps resume from
`EXECUTED`, `COMPENSATION_PENDING`, or `COMPENSATING`.

```mermaid
stateDiagram-v2
    [*] --> PENDING: record intent
    [*] --> PENDING_APPROVAL: record intent requiring approval
    [*] --> BLOCKED: deny or fail pre-execution checks
    PENDING --> EXECUTING: begin execution
    PENDING_APPROVAL --> EXECUTING: approval verified
    PENDING_APPROVAL --> BLOCKED: approval fails
    EXECUTING --> EXECUTED: record successful effect
    EXECUTING --> ZERO_EFFECT: no mutation detected
    EXECUTING --> FAILED: execution or post-state capture fails
    EXECUTING --> AMBIGUOUS_EXECUTION: execution times out
    AMBIGUOUS_EXECUTION --> EXECUTED: reconciliation confirms effect

    EXECUTED --> COMPENSATION_PENDING: rollback_run
    COMPENSATION_PENDING --> COMPENSATING: begin compensation
    COMPENSATION_PENDING --> COMPENSATION_FAILED: manual follow-up required
    COMPENSATING --> COMPENSATING: recover_stranded_compensations resumes
    COMPENSATING --> COMPENSATED: restore or recognize restored state
    COMPENSATING --> COMPENSATION_FAILED: compensation fails
    COMPENSATING --> ROLLBACK_CONFLICT: live state conflicts

    [*] --> WOULD_EXECUTE: shadow preview permits
    [*] --> WOULD_REQUIRE_APPROVAL: shadow preview requires approval
    [*] --> WOULD_BLOCK: shadow preview blocks
```

## Quickstart (`uv` / `uvx`)

```powershell
# 1. Install dependencies
uv sync

# 2. (Standalone projects) Scaffold starter policies/policy.yaml & .env.example
uv run revertx init

# 3. Validate policies/policy.yaml fail-closed
uv run revertx check-policy

# 4. Run the MCP safety proxy against the local demo e-commerce store (live or shadow)
uv run revertx proxy --target demo
uv run revertx proxy --target demo --mode shadow
#    CI gate: --json emits one JSON object per intercepted action on stderr
#    (stdout stays MCP protocol) -> uv run revertx proxy --target demo --mode shadow --json 2> decisions.jsonl

# 5. Launch the FastAPI + HTMX Safety Console (1-click Undo & OCC Conflicts)
uv run revertx dashboard
```

When published to PyPI, run zero-install via `uvx revertx` or install via `pip install revertx`.

### Docker Compose (Postgres ledger + gateway + console)

The repo ships a `docker-compose.yml` that runs PostgreSQL 16, the HTTP Safety
Gateway, and the Safety Console. The stack is exercised by CI on every push
(`.github/workflows/docker.yml`).

```bash
# 1. Configure — compose reads .env automatically
cp .env.example .env
#    In .env set at least:
#      REVERTX_PG_PASSWORD=...          (required — compose refuses to start without it)
#      REVERTX_API_TOKEN=...            (gateway + console fail closed without it)
#      REVERTX_ALLOWED_IPS=["*"]        (container traffic arrives from a Docker
#                                        bridge IP, not 127.0.0.1; the token is the gate)

# 2. Build and start — --wait blocks until postgres, gateway, and console
#    report healthy (cold start takes ~10-20s; drop --wait on later starts:
#    docker compose up -d)
docker compose up -d --build --wait

# 3. Verify — every request needs the Bearer token
curl -H "Authorization: Bearer YOUR_TOKEN" http://localhost:8080/healthz   # {"status":"ok"}
curl -H "Authorization: Bearer YOUR_TOKEN" http://localhost:8000/          # Safety Console HTML
curl http://localhost:8080/healthz                                        # 401/403 — fail-closed
```

| Service | Port | Notes |
|---|---|---|
| `postgres` | internal | append-only ledger DB, volume `revertx_pg_data` |
| `revertx-gateway` | `8080` | HTTP Safety Gateway. Default upstream is `http://host.docker.internal:9000`; set `REVERTX_UPSTREAM_BASE_URL` to your target and `REVERTX_ALLOW_LOCAL_UPSTREAM=true` to allow a host-local (private) upstream — the SSRF guard blocks private addresses otherwise |
| `revertx-dashboard` | `8000` | Safety Console. Authenticates via the `Authorization: Bearer` header — the web UI has no token entry yet, so reach it through a reverse proxy that injects the header, or verify it with `curl` as above |

Tear down with `docker compose down` (add `-v` to drop the Postgres volume).

---

## Example Policies

Copy a worked example into `policies/policy.yaml` (or pass its path with
`--path` / `REVERTX_POLICY_PATH`) and adapt the tool names to your setup. Each
example classifies every tool explicitly, so unlisted tools still fail closed.
The `compensator` values are names of handlers you register at runtime; see the
header comment in each file for the contract rationale.

| MCP toolset | Example policy | Contracts at a glance |
| --- | --- | --- |
| GitHub (issues and PRs) | [`examples/policies/github-mcp.yaml`](examples/policies/github-mcp.yaml) | Issue/PR writes `transactional`; repo deletion `irreversible` |
| PostgreSQL | [`examples/policies/postgres-mcp.yaml`](examples/policies/postgres-mcp.yaml) | `SELECT` `read_only`; migrations `unsupported`; row writes `compensatable` |
| Filesystem | [`examples/policies/filesystem-mcp.yaml`](examples/policies/filesystem-mcp.yaml) | Reads `read_only`; writes `compensatable`; `rm` `irreversible` |
| Slack | [`examples/policies/slack-mcp.yaml`](examples/policies/slack-mcp.yaml) | Posts/edits `transactional`; reactions `compensatable` (inverse pair); message deletion `irreversible` |
| Jira | [`examples/policies/jira-mcp.yaml`](examples/policies/jira-mcp.yaml) | Issue/comment writes `transactional`; transitions need a reverse workflow edge; issue deletion `irreversible` |

Validate any of them with, for example:

```powershell
uv run revertx check-policy --path examples/policies/github-mcp.yaml
```

---

## Python `@protect` SDK Quickstart

```python
import asyncio
from revertx import RevertXClient
from revertx.core.ledger import LedgerStore
from revertx.core.models import RecoveryContract, SnapshotData
from revertx.core.policy import load_policy

async def main() -> None:
    ledger = LedgerStore("sqlite+aiosqlite:///./revertx_ledger.db")
    await ledger.init_schema()
    policy = load_policy("policies/policy.yaml")
    client = RevertXClient(ledger, policy=policy)

    async def snapshot_order(args: dict, phase: str) -> SnapshotData:
        # Read live record state & version from your DB before/after mutation
        ...

    async def restore_order(args: dict, before_state: dict) -> None:
        # Idempotent compensator restoring prior state
        ...

    @client.protect(
        tool_name="update_order_status",
        recovery_contract=RecoveryContract.COMPENSATABLE,
        snapshot_fn=snapshot_order,
        compensator_fn=restore_order,
    )
    async def update_order_status(order_id: int, new_status: str) -> str:
        ...

    async with client.session("billing-agent") as run_id:
        await update_order_status(402, "Cancelled")
        # Trigger manual reverse-DAG rollback if needed:
        await client.rollback(run_id)

    await ledger.close()
```

---

## Golden Scenarios Verified Continuously

- **Scenario A (Policy Gate + Verified Rollback):** Agent updates `Order #402` (`Shipped` → `Cancelled`), then attempts `issue_refund(order_id=402, amount=15000)`. Deterministic policy checks (`15000 > approval_required_above: 1000` and `15000 > verified order amount 1500`) freeze the call in `PENDING_APPROVAL` with an `action_hash`-bound Telegram alert. Tapping **🛑 Reject & Undo** blocks the payout permanently and restores `Order #402` back to `Shipped`.
- **Scenario B (Blast-Radius Circuit Breaker):** Attempting >5 row mutations or >5 write calls within 60 seconds trips the durable circuit breaker **before** hitting the database, logs `BLOCKED`, and dispatches a Telegram safety alert.

---

## Telegram Setup

Copy `.env.example` to `.env` and configure:
```env
REVERTX_TELEGRAM_BOT_TOKEN=your_bot_token
REVERTX_TELEGRAM_CHAT_ID=your_chat_id
REVERTX_APPROVAL_TIMEOUT_SECONDS=120
```
Never commit `.env`.

---

## Roadmap

- [x] **PostgreSQL live-server end-to-end validation** — schema, OCC saga
  lifecycle, row locking, and crash-recovery sweeps now pass against a live
  PostgreSQL 18 server (`tests/test_postgres_e2e.py`).
- [ ] **PostgreSQL multi-node cluster validation** — replication lag, failover,
  and pool churn are still untested. If you run agents against a cluster,
  [I'd like you to try to break it](https://github.com/NANDA072007/revertX/issues).
- [ ] More MCP server presets in `policies/policy.yaml`
- [ ] OpenTelemetry export for approval/rollback events
- [x] Machine-readable shadow-mode output (`--json`) for CI gates — one JSON
  object per intercepted action on stderr (JSON Lines), documented above

---

## Verification

```powershell
uv run ruff check .
uv run mypy src/
uv run pytest -v
uv build
```

Optional live-PostgreSQL end-to-end suite (skipped when unset):

```powershell
$env:REVERTX_TEST_PG_URL = "postgresql+asyncpg://user:pass@127.0.0.1:5432/revertx_e2e"
uv run pytest tests/test_postgres_e2e.py -v
```

---

## Star this repo

If RevertX saves you from even one bad agent run, drop a ⭐ on
**[the repo](https://github.com/NANDA072007/revertX)** — it's the cheapest way
to help this project get discovered.
