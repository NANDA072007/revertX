# Contributing to RevertX

Thank you for contributing to **RevertX**!

## Development Setup

```powershell
uv sync
uv run pytest -v
```

## Non-Negotiable Engineering Rules

Before opening a pull request, read [rules.md](rules.md):

1. **Keep `core/` Framework-Agnostic:** Modules in `src/revertx/core/` must never import from `adapters/`, `dashboard/`, or `demo_store/`.
2. **Keep Adapters Thin:** Keep `mcp_proxy.py`, `mcp_http.py`, `sdk.py`, and `http_gateway.py` under the 250-line soft cap with zero core business logic in adapters.
3. **Fail Closed by Default:** Never swallow exceptions or bypass missing policies/snapshots/approvals.
4. **Tests & Quality Gates Required:** Every PR must pass:
   ```powershell
   uv run ruff check .
   uv run mypy src/
   uv run pytest -v
   ```
   Golden Scenarios A & B (`tests/test_golden_scenarios.py`) must always pass.
