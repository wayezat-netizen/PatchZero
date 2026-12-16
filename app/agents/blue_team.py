"""Blue-Team defensive patch proposal agent (Spec Sec 6.3, 9.3, 14.3)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from app.agents.llm_provider import (
    LLMProvider,
    LLMProviderError,
    build_advisory_web_patch,
    get_llm_provider,
)
from app.core.patches.diff_validator import validate_unified_diff
from app.core.patches.schema import Patch


def _strip_fake_diff_headers(advisory_text: str) -> str:
    """Remove invented diff file headers (--- a/..., +++ b/..., @@ ... @@) from black-box guidance."""
    cleaned_lines: list[str] = []
    for line in (advisory_text or "").splitlines():
        if line.startswith(("--- a/", "+++ b/", "--- ", "+++ ", "@@ ")):
            continue
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines).strip()


def _propose_advisory_patch_for_url_finding(
    *,
    finding: dict[str, Any],
    workspace_id: str,
    attempt_no: int,
    previous_failure: str | None,
    provider: LLMProvider,
) -> Patch:
    finding_id = str(finding.get("finding_id") or "")
    loc = finding.get("location") or {}
    target_url = str(loc.get("url") or "")
    method = str(loc.get("method") or "GET").upper()
    parameter = loc.get("parameter")
    evidence_summary = "; ".join(
        str(ev.get("response_summary") or ev.get("redacted_request") or ev.get("source_excerpt") or "")
        for ev in (finding.get("evidence") or [])
        if isinstance(ev, dict)
    )
    remediation_hint = str(finding.get("remediation") or "")

    advisory_fn = getattr(provider, "propose_advisory_patch", None)
    if callable(advisory_fn):
        try:
            output = advisory_fn(
                title=str(finding.get("title") or ""),
                cwe_ids=list(finding.get("cwe_ids") or []),
                target_url=target_url,
                method=method,
                parameter=str(parameter) if parameter is not None else None,
                rule_id=finding.get("analyzer_rule_id"),
                evidence_summary=evidence_summary,
                remediation_hint=remediation_hint,
                previous_failure=previous_failure,
            )
            diff_text = _strip_fake_diff_headers(output.unified_diff)
            rationale = output.rationale
            expected_prop = output.expected_security_property
            assumptions = list(output.assumptions or [])
            confidence = output.confidence
        except LLMProviderError:
            diff_text, rationale, expected_prop, assumptions = build_advisory_web_patch(
                title=str(finding.get("title") or ""),
                cwe_ids=list(finding.get("cwe_ids") or []),
                target_url=target_url,
                method=method,
                parameter=str(parameter) if parameter is not None else None,
                rule_id=finding.get("analyzer_rule_id"),
                remediation_hint=remediation_hint,
            )
            confidence = "MEDIUM"
    else:
        diff_text, rationale, expected_prop, assumptions = build_advisory_web_patch(
            title=str(finding.get("title") or ""),
            cwe_ids=list(finding.get("cwe_ids") or []),
            target_url=target_url,
            method=method,
            parameter=str(parameter) if parameter is not None else None,
            rule_id=finding.get("analyzer_rule_id"),
            remediation_hint=remediation_hint,
        )
        confidence = "MEDIUM"

    return Patch(
        finding_id=finding_id,
        workspace_id=workspace_id,
        unified_diff=diff_text,
        attempt_no=attempt_no,
        status="NEEDS_HUMAN",
        advisory_only=True,
        rationale=(
            f"{rationale} "
            "(Black-box URL scan: no server source files are available, so apply this guidance in the handler/config serving this URL.)"
        ).strip(),
        expected_security_property=expected_prop,
        assumptions=assumptions,
        confidence=confidence,
        changed_files=[],
    )


def propose_patch_for_finding(
    *,
    finding: dict[str, Any],
    workspace_root: Path | None,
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
        if loc.get("url") or finding.get("language") == "http" or finding.get("analyzer") == "web_dast":
            return _propose_advisory_patch_for_url_finding(
                finding=finding,
                workspace_id=workspace_id,
                attempt_no=attempt_no,
                previous_failure=previous_failure,
                provider=provider,
            )
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="NEEDS_HUMAN",
            rationale="Finding has no file location; cannot auto-generate patch.",
        )

    if workspace_root is None:
        return Patch(
            finding_id=finding_id,
            workspace_id=workspace_id,
            unified_diff="",
            attempt_no=attempt_no,
            status="NEEDS_HUMAN",
            rationale="No writable workspace available for source file patching.",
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
