"""JSON Lines records for intercepted MCP tool calls (machine-readable output).

Emitted by the MCP proxy when ``--json`` / ``REVERTX_LOG_FORMAT=json`` is set,
so CI gates can diff shadow-mode decisions programmatically (issue #4).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any


def args_hash(arguments: dict[str, Any]) -> str:
    """Stable sha256 prefix over canonical (redacted) arguments — safe to log."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def json_record(
    *,
    decision: str,
    tool_name: str,
    arguments: dict[str, Any],
    run_id: str,
    step_id: str,
    error_detail: str | None = None,
    preview: str | None = None,
) -> str:
    """One JSON Lines object describing a single intercepted action."""
    payload: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "action": "tools/call",
        "decision": decision,
        "tool_name": tool_name,
        "args_hash": args_hash(arguments),
        "run_id": run_id,
        "step_id": step_id,
    }
    if error_detail:
        payload["error"] = error_detail
    if preview is not None:
        payload["preview"] = preview
    return json.dumps(payload, separators=(",", ":"), default=str)
