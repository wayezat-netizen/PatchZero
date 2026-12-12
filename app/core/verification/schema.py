"""Canonical Verification model and gate result schemas (Spec Sec 9.2, 11.4)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


class GateResult(BaseModel):
    """Outcome of a single mandatory verification gate."""

    gate: str
    passed: bool
    status: str
    details: str = ""
    duration_ms: int = 0


class TestSummary(BaseModel):
    """Summary of regression test execution in the patched workspace."""

    command: str
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    exit_code: int = 0
    output_excerpt: str = ""


class Verification(BaseModel):
    """Canonical Verification entity aligned with Master Technical Specification Sec 11.4."""

    verification_id: str = Field(default_factory=lambda: str(uuid4()))
    patch_id: str
    reattack_status: Literal[
        "EXPLOIT_BLOCKED",
        "EXPLOIT_STILL_SUCCEEDS",
        "SAST_RECHECK_PASSED",
        "SAST_RULE_STILL_MATCHES",
        "ERROR",
        "SKIPPED",
    ]
    test_summary: TestSummary
    build_status: Literal["PASSED", "FAILED", "SKIPPED"]
    gates_json: list[GateResult] = Field(default_factory=list)
    final_status: Literal["VERIFIED", "REJECTED"]
    failure_feedback: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
