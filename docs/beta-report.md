# Beta Report — RevertX v0.2.1

*2026-12-28. Three real MCP sessions against the shipped `revertx` proxy
(`revertx proxy --transport stdio --target demo`), run exactly as an agent would
call it. No mocks: every output below is copied from the live run.*

**Setup:** Python 3.12, local WAL-mode SQLite demo store + SQLite ledger,
default `policies/policy.yaml`, proxy spawned as a subprocess over stdio MCP
(JSON-RPC 2025-06-18). Driver: `initialize` → `tools/call` → read ledger →
`revertx rollback <run_id>` → re-read.

---

## Session A — live write, then one-command rollback

**What happened:** the agent updated order #402 (`Shipped` → `Cancelled`), then
the run was rolled back with a single command.

```text
before       {"order_id":402, "status":"Shipped",    "version":1}
write result {"previous_status":"Shipped","new_status":"Cancelled","version":2}
after write  {"order_id":402, "status":"Cancelled",  "version":2}

$ revertx rollback da4fc014-eb4a-44bb-a4fb-3a50debe9e11
Run da4fc014-eb4a-44bb-a4fb-3a50debe9e11: ROLLED_BACK
(compensated=1, skipped=0, conflicts=0, manual_followup=0)

after rollback {"order_id":402, "status":"Shipped", "version":3}
```

**Result:** ✅ restored to pre-write state. `compensated=1, conflicts=0` —
OCC found no external edit, so the restore was clean. Version advanced to 3
(the restore itself is an audited ledger event, not a silent rewind).

Ledger trace from the proxy (stderr, human-readable):

```text
[RevertX] SUCCESS run_id=da4fc014-… tool=update_order_status
[RevertX] INTERCEPT run_id=da4fc014-… tool=get_order
[RevertX] SUCCESS run_id=da4fc014-… tool=get_order
```

---

## Session B — shadow mode as a CI gate (`--json`)

**What happened:** same write issued with `--mode shadow --json`. Nothing touched
the database; one JSON object per intercepted action went to stderr (JSON Lines).

```json
{"timestamp":"2026-12-28T12:37:05.753Z","action":"tools/call",
 "decision":"WOULD_EXECUTE","tool_name":"update_order_status",
 "args_hash":"2d976714ed592c3b","run_id":"5fe7a6ff-…","step_id":"9e294a70-…",
 "preview":"{\"before_state\":{\"order_id\":402,\"status\":\"Shipped\",\"version\":1,…}"}
```

**Result:** ✅ deterministic decision (`WOULD_EXECUTE`), stable `args_hash`,
`before_state` preview, zero mutations. A CI job can diff this file between
commits to catch a policy change that would start blocking (or allowing) writes.

---

## Session C — policy gate blocks an oversized refund

**What happened:** agent called `issue_refund(order_id=402, amount=15000)`
against an order worth `1500`. Policy requires approval above threshold; no
approver was available, so the gate **failed closed** after the timeout.

```text
before              {"order_id":402,"amount":1500.0,"status":"Shipped","version":1}
refund attempt      → [RevertX BLOCKED] Approval '4879735f-…' timed out after 120s.
after blocked try   {"order_id":402,"amount":1500.0,"status":"Shipped","version":1}
```

Ledger trace:

```text
[RevertX] INTERCEPT run_id=11ef6b58-… tool=issue_refund
MCP BLOCKED run_id=11ef6b58-… tool=issue_refund detail=Approval '4879735f-…' timed out after 120s.
[RevertX] BLOCKED run_id=11ef6b58-… tool=issue_refund
```

**Result:** ✅ `15000 > 1500` never reached the store — `version` stayed at 1,
`status` unchanged. Fail-closed, not fail-open: with no human on the wire the
money did not move.

---

## What this proves (and what it doesn't)

| Claim | Evidence |
|---|---|
| Pre-state snapshot + one-command rollback restores a write | Session A, live |
| Rollback is audited (version bumps, ledger states), not a silent rewind | Session A, `version:1→2→3` |
| Shadow mode makes zero mutations and emits CI-diffable decisions | Session B |
| Unclear/awaiting-approval policy blocks the write | Session C |
| Deterministic (no second LLM in any decision path) | All three: rule checks only |

**Not yet proven (honest scope):** multi-node PostgreSQL cluster behavior
(replication lag, failover, pool churn) — single-server PG e2e passes
(`tests/test_postgres_e2e.py`), cluster validation is tracked in
[issue #11](https://github.com/NANDA072007/revertX/issues/11). Telegram
approval was exercised via its timeout path only; a tap-approve round trip
needs a live bot.

## Reproduce

```bash
pip install revertx
revertx init && revertx check-policy
revertx proxy --target demo            # live
revertx proxy --target demo --mode shadow --json 2> decisions.jsonl
revertx rollback <run_id>              # undo the run
```
