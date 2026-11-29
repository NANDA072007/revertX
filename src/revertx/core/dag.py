"""Parent-child Action DAG builder and deterministic reverse topological sorter."""

from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Sequence

from revertx.core.exceptions import RevertXError
from revertx.core.models import ActionLogRecord


def topological_execution_order(steps: Sequence[ActionLogRecord]) -> list[ActionLogRecord]:
    """Validate DAG acyclicity and return steps in deterministic parent-before-child order."""
    if not steps:
        return []

    by_id: dict[str, ActionLogRecord] = {step.step_id: step for step in steps}
    in_degree: dict[str, int] = {step.step_id: 0 for step in steps}
    children: dict[str, list[str]] = defaultdict(list)

    for step in steps:
        parent_id = step.parent_step_id
        if parent_id is None:
            continue
        if parent_id == step.step_id:
            raise RevertXError(
                f"Step {step.step_id} cannot reference itself as parent.",
                run_id=step.run_id,
                step_id=step.step_id,
            )
        if parent_id not in by_id:
            raise RevertXError(
                f"Step {step.step_id} references missing parent {parent_id}.",
                run_id=step.run_id,
                step_id=step.step_id,
            )
        children[parent_id].append(step.step_id)
        in_degree[step.step_id] += 1

    # Min-heap keyed by (sequence_num, step_id) guarantees deterministic ordering.
    ready: list[tuple[int, str]] = [
        (by_id[step_id].sequence_num, step_id)
        for step_id, degree in in_degree.items()
        if degree == 0
    ]
    heapq.heapify(ready)

    ordered: list[ActionLogRecord] = []
    while ready:
        _, current_id = heapq.heappop(ready)
        ordered.append(by_id[current_id])
        for child_id in children[current_id]:
            in_degree[child_id] -= 1
            if in_degree[child_id] == 0:
                heapq.heappush(ready, (by_id[child_id].sequence_num, child_id))

    if len(ordered) != len(steps):
        run_id = steps[0].run_id
        raise RevertXError(
            f"Cycle detected in action DAG for run {run_id}.",
            run_id=run_id,
        )

    return ordered


def reverse_execution_order(steps: Sequence[ActionLogRecord]) -> list[ActionLogRecord]:
    """Return steps in reverse topological order (children before parents, latest first)."""
    forward = topological_execution_order(steps)
    forward.reverse()
    return forward
