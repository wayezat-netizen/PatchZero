"""LangGraph state model and audit event helpers (Spec Sec 6.4, 7.3)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, TypedDict
from uuid import uuid4


EventStage = Literal["SCAN", "RED_TEAM", "BLUE_TEAM", "VERIFY", "SYSTEM"]
EventLevel = Literal["INFO", "WARNING", "ERROR", "SUCCESS"]


class PatchZeroState(TypedDict, total=False):
    """Canonical LangGraph state shared across nodes (Spec Sec 6.4)."""

    job_id: str
    project_id: str
    workspace_id: str
    workspace_root: str
    original_root: str
    mode: str  # REPORT_ONLY | ASSISTED_FIX
    scope: dict[str, Any]
    project_profile: dict[str, Any]
    raw_scan_results: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    finding_queue: list[str]
    active_finding_id: str | None
    exploit_result: dict[str, Any] | None
    patch_proposal: dict[str, Any] | None
    patch_attempt: int
    max_patch_attempts: int
    verification: dict[str, Any] | None
    events: list[dict[str, Any]]
    patches: list[dict[str, Any]]
    verifications: list[dict[str, Any]]
    final_status: str
    errors: list[str]


def make_event(
    *,
    job_id: str,
    stage: EventStage,
    level: EventLevel,
    message: str,
    finding_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create an audit event conforming to Spec Sec 7.3."""
    return {
        "event_id": str(uuid4()),
        "job_id": job_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "stage": stage,
        "level": level,
        "message": message,
        "finding_id": finding_id,
        "metadata": metadata or {},
    }
