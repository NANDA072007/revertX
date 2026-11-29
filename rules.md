# RevertX Engineering & AI Collaboration Rules

> **Single Source of Truth:** All human contributors and AI coding agents MUST read and obey every rule in this document before modifying any file in this repository.

---

## A. Non-Negotiable Security Invariants

1. **Strict Ledger Isolation:** The AI agent being proxied must NEVER have write, update, or delete access to RevertX's ledger database, `policy.yaml`, or approval records.
2. **Fail-Closed by Default:** If `policy.yaml` is missing or malformed, if a write tool is unclassified, if the snapshot capture fails, or if a human approval times out, RevertX MUST block execution. Never fail open.
3. **Zero Hardcoded Secrets:** Never hardcode API keys, Telegram bot tokens, chat IDs, or database credentials. Load exclusively from environment variables via `pydantic-settings` and keep `.env` in `.gitignore`.
4. **Tamper-Evident Append-Only History:** Never delete rows from `action_logs` or `rollback_logs`. State transitions append new status records or update terminal states with timestamps.
5. **Idempotent Rollbacks Only:** Every compensating rollback function must be safe to run multiple times without corrupting state (use idempotency keys and verify current record state before restoring).

---

## B. Architecture & Code Discipline

6. **Strict Core vs. Adapter Boundary:** Code inside `src/revertx/core/` must NEVER import from `src/revertx/adapters/`, `src/revertx/dashboard/`, or `demo_store/`. Dependencies always point inward toward `core/`.
7. **Build Once, Keep Adapters Thin:** Put all policy, snapshotting, approval, and rollback logic in `core/`. Keep MCP, SDK, and HTTP adapters under a soft cap of 250 lines of glue code each (zero core business logic in adapters, no mutating private `_engine` attributes, never strip logging or security wiring to save lines).
8. **Async-First I/O:** Use async I/O (`async def`, `httpx.AsyncClient`, async SQLAlchemy) for all database, network, and proxy operations to avoid blocking concurrent agent calls.
9. **Strong Typing & Boundary Validation:** Use Python 3.12+ type hints on all functions and Pydantic v2 models for all configs, tool arguments, and ledger payloads. No untyped `dict[str, Any]` leaking across core module boundaries unless explicitly justified for raw JSON tool payloads.
10. **No Enterprise Bloat in MVP:** Do NOT introduce Kubernetes, Redis, Kafka, Celery, microservices, or complex auth/billing during Milestones 0–5 unless explicitly requested. Use SQLite locally and standard PostgreSQL for cloud.
11. **No Silent Failures:** Never write bare `except:` or `except Exception: pass`. Log structured errors with `run_id` and `step_id` and surface explicit custom exception types (`PolicyViolationError`, `SnapshotCaptureError`, `ApprovalTimeoutError`, `RollbackError`).

---

## C. Testing & Quality Gates

12. **No Milestone Done Without Tests:** Every milestone must ship with passing `pytest` unit/integration tests covering both the happy path AND failure/rejection paths.
13. **Golden Scenario Regression Lock:** Once Milestone 4 is complete, automated tests for Scenario A (hallucinated ₹15,000 refund + rollback) and Scenario B (blast-radius bulk-write block) must pass on every future change.
14. **Lint & Type Clean:** All code must pass `uv run ruff check .` and `uv run mypy src/` cleanly before finishing a milestone.

---

## D. AI Agent Workflow & Collaboration Rules

15. **Check `rules.md` First:** Treat `rules.md` as the single source of truth before modifying any file.
16. **Plan Before Coding:** Before writing code for a new milestone or feature, explain the design, list the files you will create/modify, and highlight edge cases. Wait for approval on major architecture or schema changes.
17. **One Milestone at a Time:** Never jump ahead to future milestones or refactor unrelated files without asking.
18. **Teach as You Build:** Explain complex distributed-systems, MCP, or security concepts in plain, direct English so the founder deeply understands every line of the codebase.
19. **Exact Verification Commands:** After every code change, provide exact terminal commands (`uv run ...`) and expected output so everything can be verified locally.
20. **Never Fake Verification:** Never claim a test passed or a feature works unless it was actually executed and verified.
