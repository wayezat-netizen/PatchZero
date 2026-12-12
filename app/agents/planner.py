"""Planner & Triage agent node: prioritizes findings and adds LLM explanations (Spec Sec 6.1, 7.2)."""

from __future__ import annotations

import re
from typing import Any

from app.agents.llm_provider import LLMProvider, LLMProviderError, get_llm_provider
from app.agents.state import PatchZeroState, make_event


_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_CONFIDENCE_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_CASE_ID_RE = re.compile(r"\b(V\d{2})\b", re.IGNORECASE)

_PATH_TO_CASE = {
    "vulnerable_routes/auth_routes.py": "V01",
    "vulnerable_routes/admin_routes.py": "V02",
    "templates/search.html": "V03",
    "templates/comments.html": "V04",
    "vulnerable_routes/token_service.py": "V05",
    "vulnerable_routes/file_routes.py": "V06",
    "vulnerable_routes/profile_routes.py": "V07",
    "vulnerable_routes/note_routes.py": "V08",
    "vulnerable_routes/session_config.py": "V09",
    "vulnerable_routes/error_routes.py": "V10",
    "vulnerable_routes/upload_routes.py": "V11",
    "vulnerable_routes/tools_routes.py": "V12",
    "vulnerable_routes/redirect_routes.py": "V13",
    "vulnerable_routes/cors_routes.py": "V14",
    "vulnerable_routes/headers_middleware.py": "V15",
    "vulnerable_routes/password_utils.py": "V16",
    "vulnerable_routes/logging_routes.py": "V17",
    "requirements-lab.txt": "V18",
}


def infer_case_id(finding: dict[str, Any]) -> str | None:
    """Infer benchmark case ID (e.g., V01) from rule ID or file path without mutating evidence."""
    rule_id = str(finding.get("analyzer_rule_id") or "")
    match = _CASE_ID_RE.search(rule_id)
    if match:
        return match.group(1).upper()
    path = str((finding.get("location") or {}).get("path") or "").replace("\\", "/")
    for suffix, case_id in _PATH_TO_CASE.items():
        if path.endswith(suffix):
            return case_id
    return None


def prioritize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministically sort candidate findings by severity and confidence."""
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_RANK.get(str(f.get("severity", "MEDIUM")).upper(), 9),
            _CONFIDENCE_RANK.get(str(f.get("confidence", "MEDIUM")).upper(), 9),
            str(f.get("finding_id", "")),
        ),
    )


def triage_findings_node(
    state: PatchZeroState,
    *,
    llm: LLMProvider | None = None,
) -> PatchZeroState:
    """Prioritize findings and enrich each with grounded LLM explanation & remediation."""
    provider = llm or get_llm_provider()
    job_id = state.get("job_id", "local")
    findings = prioritize_findings(list(state.get("findings") or []))
    events = list(state.get("events") or [])
    errors = list(state.get("errors") or [])

    enriched: list[dict[str, Any]] = []
    for item in findings:
        f = dict(item)
        f.setdefault("status", "CANDIDATE")
        loc = f.get("location") or {}
        evidence_list = f.get("evidence") or []
        excerpt = ""
        if evidence_list and isinstance(evidence_list[0], dict):
            excerpt = str(evidence_list[0].get("source_excerpt") or "")

        try:
            triage = provider.explain_finding(
                title=str(f.get("title", "")),
                cwe_ids=list(f.get("cwe_ids") or []),
                severity=str(f.get("severity", "MEDIUM")),
                path=loc.get("path"),
                start_line=loc.get("start_line"),
                excerpt=excerpt,
            )
            if not f.get("remediation"):
                f["remediation"] = triage.remediation
            f["triage"] = triage.model_dump(mode="json")
        except LLMProviderError as exc:
            errors.append(f"Triage failed for {f.get('finding_id')}: {exc}")

        case_id = infer_case_id(f)
        if case_id:
            f["benchmark_case_id"] = case_id
        enriched.append(f)

    queue = [str(f["finding_id"]) for f in enriched if f.get("finding_id")]
    events.append(
        make_event(
            job_id=job_id,
            stage="SYSTEM",
            level="INFO",
            message=f"Planner prioritized {len(enriched)} candidate finding(s) using {provider.provider_name}.",
            metadata={"provider": provider.provider_name, "model": provider.model_name},
        )
    )
    return {
        **state,
        "findings": enriched,
        "finding_queue": queue,
        "events": events,
        "errors": errors,
        "final_status": "TRIAGING",
    }
