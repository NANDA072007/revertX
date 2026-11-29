"""Upstream MCP tool schema and description rug-pull detector."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Any

from revertx.core.exceptions import PolicyViolationError
from revertx.core.ledger import LedgerStore
from revertx.core.models import canonical_json


def compute_tool_fingerprint(
    *,
    name: str,
    description: str | None,
    input_schema: dict[str, Any] | None,
) -> str:
    """Compute canonical SHA-256 fingerprint of an MCP tool's contract and description."""
    payload = {
        "description": description or "",
        "inputSchema": input_schema or {},
        "name": name,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class ToolSchemaGuard:
    """Pins upstream MCP tool fingerprints on discovery and blocks post-approval rug pulls."""

    def __init__(self, ledger: LedgerStore) -> None:
        self._ledger = ledger

    async def verify_or_pin_tools(self, tools: Sequence[Any]) -> None:
        """Pin initial fingerprints and fail closed if any tool schema or description drifts."""
        for tool in tools:
            name = str(tool.name)
            description = getattr(tool, "description", None)
            input_schema = getattr(tool, "inputSchema", None)
            if input_schema is None:
                input_schema = getattr(tool, "parameters", None)
            fp = compute_tool_fingerprint(
                name=name,
                description=description,
                input_schema=input_schema if isinstance(input_schema, dict) else None,
            )
            pinned = await self._ledger.get_or_pin_tool_fingerprint(name, fp)
            if pinned != fp:
                raise PolicyViolationError(
                    f"Tool schema/description drift ('rug pull') detected for '{name}'."
                )

    async def verify_single_tool(self, tool: Any) -> None:
        """Verify one tool's current upstream definition matches its pinned fingerprint."""
        await self.verify_or_pin_tools([tool])
