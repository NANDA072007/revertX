"""FastAPI + HTMX routes rendering runs, action DAGs, OCC conflicts, and 1-click Undo."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from revertx.core.ledger import LedgerStore
from revertx.core.models import (
    ActionLogRecord,
    AgentRunRecord,
    ApprovalRequestRecord,
    RollbackLogRecord,
    StepStatus,
)
from revertx.core.rollback import RollbackEngine, RollbackReport
from revertx.core.security import redact_payload

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

router = APIRouter()


class StepView(BaseModel):
    """Display model combining action_logs, approvals, and pretty-printed JSON diffs."""

    step: ActionLogRecord
    args_pretty: str
    before_pretty: str | None
    after_pretty: str | None
    output_pretty: str | None = None
    approval: ApprovalRequestRecord | None = None


def _pretty_json(raw: str | None) -> str | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
        redacted = redact_payload(parsed, include_pii=True)
        return json.dumps(redacted, indent=2, sort_keys=True)
    except ValueError:
        return raw


async def _load_run_context(
    ledger: LedgerStore,
    run_id: str,
    *,
    last_report: RollbackReport | None = None,
) -> dict[str, Any]:
    run: AgentRunRecord | None = await ledger.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    actions = await ledger.get_run_actions(run_id)
    approvals = await ledger.get_run_approvals(run_id)
    rollbacks: list[RollbackLogRecord] = await ledger.get_run_rollbacks(run_id)
    approval_by_step = {a.step_id: a for a in approvals}

    step_views = [
        StepView(
            step=act,
            args_pretty=_pretty_json(act.args_json) or "{}",
            before_pretty=_pretty_json(act.before_state_json),
            after_pretty=_pretty_json(act.after_state_json),
            output_pretty=_pretty_json(act.output_json),
            approval=approval_by_step.get(act.step_id),
        )
        for act in actions
    ]
    has_conflict = any(act.status == StepStatus.ROLLBACK_CONFLICT for act in actions)
    has_shadow = any(
        act.status
        in (
            StepStatus.WOULD_EXECUTE,
            StepStatus.WOULD_REQUIRE_APPROVAL,
            StepStatus.WOULD_BLOCK,
        )
        for act in actions
    )
    return {
        "run": run,
        "steps": step_views,
        "rollbacks": rollbacks,
        "has_conflict": has_conflict,
        "has_shadow": has_shadow,
        "last_report": last_report,
    }


@router.get("/", response_class=HTMLResponse)
async def dashboard_index(request: Request) -> HTMLResponse:
    """Render the live agent runs overview."""
    ledger: LedgerStore = request.app.state.ledger
    runs = await ledger.list_runs()
    return templates.TemplateResponse(request, "index.html", {"runs": runs})


@router.get("/partials/runs", response_class=HTMLResponse)
async def dashboard_runs_partial(request: Request) -> HTMLResponse:
    """Render the HTMX polling fragment for live agent runs."""
    ledger: LedgerStore = request.app.state.ledger
    runs = await ledger.list_runs()
    return templates.TemplateResponse(request, "partials/run_table.html", {"runs": runs})


@router.get("/runs/{run_id}", response_class=HTMLResponse)
async def run_detail(request: Request, run_id: str) -> HTMLResponse:
    """Render step-by-step DAG, OCC snapshots, crypto approvals, and 1-click Undo."""
    ledger: LedgerStore = request.app.state.ledger
    ctx = await _load_run_context(ledger, run_id)
    return templates.TemplateResponse(request, "run_detail.html", ctx)


@router.post("/runs/{run_id}/undo", response_class=HTMLResponse)
async def undo_run(request: Request, run_id: str) -> HTMLResponse:
    """Trigger idempotent reverse-DAG rollback and return updated run detail."""
    ledger: LedgerStore = request.app.state.ledger
    rollback_engine: RollbackEngine = request.app.state.rollback_engine
    if await ledger.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    report = await rollback_engine.rollback_run(run_id, raise_on_failure=False)
    ctx = await _load_run_context(ledger, run_id, last_report=report)
    template_name = (
        "partials/run_detail_content.html"
        if request.headers.get("HX-Request") == "true"
        else "run_detail.html"
    )
    return templates.TemplateResponse(request, template_name, ctx)
