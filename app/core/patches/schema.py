"""Canonical Patch model and diff validation schemas (Spec Sec 9, 11.4)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field


PatchStatus = Literal[
    "PROPOSED",
    "APPLIED",
    "VERIFIED",
    "REJECTED",
    "ROLLED_BACK",
    "NEEDS_HUMAN",
    "UNRESOLVED",
]


class Patch(BaseModel):
    """Canonical Patch entity aligned with Master Technical Specification Sec 11.4."""

    patch_id: str = Field(default_factory=lambda: str(uuid4()))
    finding_id: str
    workspace_id: str
    unified_diff: str
    attempt_no: int = 1
    status: PatchStatus = "PROPOSED"
    rationale: str = ""
    expected_security_property: str = ""
    assumptions: list[str] = Field(default_factory=list)
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    changed_files: list[str] = Field(default_factory=list)
    advisory_only: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DiffValidationResult(BaseModel):
    """Result of validating a unified diff before applying to a disposable workspace."""

    valid: bool
    reason: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0
