"""Blue-Team defensive patch proposal agent (Spec Sec 6.3, 9.3, 14.3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.agents.llm_provider import LLMProvider, LLMProviderError, get_llm_provider
from app.core.patches.diff_validator import validate_unified_diff
from app.core.patches.schema import Patch


def propose_patch_for_finding(
    *,
    finding: dict[str, Any],
    workspace_root: Path,
    workspace_id: str,
    attempt_no: int = 1,
    previous_failure: str | None = None,
    llm: LLMProvider | None = None,
) -> Patch:
    """Generate and validate a minimal unified diff proposal for a confirmed finding."""
    provider = llm or get_llm_provider()
    finding_id = str(finding.get("finding_id") or "")
    loc = finding.get("location") or {}
    rel_path = str(loc.get("path") or "").replace("\\", "/")

    if not rel_path:
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="NEEDS_HUMAN",
            rationale="Finding has no file location; cannot auto-generate patch.",
        )

    target_file = (workspace_root.resolve() / rel_path).resolve()
    if not target_file.is_relative_to(workspace_root.resolve()) or not target_file.is_file():
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="NEEDS_HUMAN",
            rationale=f"Target file '{rel_path}' not found inside disposable workspace.",
        )

    file_content = target_file.read_text(encoding="utf-8", errors="replace")
    evidence_summary = "; ".join(
        str(ev.get("response_summary") or ev.get("source_excerpt") or "")
        for ev in (finding.get("evidence") or [])
        if isinstance(ev, dict)
    )
    start_line = loc.get("start_line")
    if start_line:
        evidence_summary = f"Line {start_line}: {evidence_summary}" if evidence_summary else f"Line {start_line}"

    try:
        output = provider.propose_patch(
            case_id=finding.get("benchmark_case_id"),
            title=str(finding.get("title") or ""),
            cwe_ids=list(finding.get("cwe_ids") or []),
            allowed_file=rel_path,
            file_content=file_content,
            evidence_summary=evidence_summary,
            previous_failure=previous_failure,
        )
    except LLMProviderError as exc:
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="REJECTED",
            rationale=f"LLM provider error: {exc}",
        )

    if output.needs_human or not output.unified_diff.strip():
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="NEEDS_HUMAN",
            rationale=output.rationale or "Blue-Team requested human review.",
            confidence=output.confidence,
        )

    validation = validate_unified_diff(output.unified_diff, allowed_files={rel_path})
    if not validation.valid:
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff=output.unified_diff,
            attempt_no=attempt_no,
            status="REJECTED",
            rationale=f"Diff validation failed: {validation.reason}",
            changed_files=validation.changed_files,
            confidence=output.confidence,
        )

    return Patch(
        finding_id=finding_id,
        workspace_id=workspace_id,
        unified_diff=output.unified_diff,
        attempt_no=attempt_no,
        status="PROPOSED",
        rationale=output.rationale,
        expected_security_property=output.expected_security_property,
        assumptions=output.assumptions,
        confidence=output.confidence,
        changed_files=validation.changed_files,
    )
