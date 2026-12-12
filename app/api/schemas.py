"""Pydantic request/response models for PatchZero /api/v1 REST endpoints (Spec Sec 11.1-11.2)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ProjectDescriptorRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    source_type: Literal["local_lab", "github", "website_url"]
    repo_url: str | None = None
    target_url: str | None = None
    authorized: bool = False
    lab_mode: bool = False


class StartScanRequest(BaseModel):
    project_id: str = Field(..., min_length=1)
    mode: Literal["REPORT_ONLY", "ASSISTED_FIX"] = "REPORT_ONLY"
    scope: dict[str, Any] = Field(default_factory=lambda: {"lab_mode": True, "target_url": "testclient"})
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    run_async: bool = True
    selected_cases: list[str] | None = None


class VerifyFindingRequest(BaseModel):
    scope: dict[str, Any] | None = None
