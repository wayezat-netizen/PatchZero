"""Canonical finding model and secret redaction from the PatchZero contract."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|API_KEY|SIGNING_KEY|SIGNING_SECRET|PASSWORD|PASSWD|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|TOKEN)[A-Z0-9_]*)"
    r"(\s*[:=]\s*)([\"'])([^\"'\n]+)([\"'])"
)
_DICT_SECRET_RE = re.compile(
    r"(?i)([\"'](?:password|passwd|secret|secret_key|api_key|token|access_token|auth_token|signing_secret)[\"']\s*:\s*)"
    r"([\"'])([^\"'\n]+)([\"'])"
)
_BANDIT_SECRET_RE = re.compile(
    r"(?i)(Possible hardcoded password:\s*)([\"'])([^\"'\n]+)([\"'])"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")
_LOG_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api_key)=([^\s\"'{}]+)"
)


def redact_secrets(text: str | None) -> str | None:
    """Redact credential literals from source snippets and tool messages (Sec 8.3, 10.4)."""
    if text is None:
        return None
    redacted = _SECRET_ASSIGN_RE.sub(r"\1\2\3[REDACTED]\5", text)
    redacted = _DICT_SECRET_RE.sub(r"\1\2[REDACTED]\4", redacted)
    redacted = _BANDIT_SECRET_RE.sub(r"\1\2[REDACTED]\4", redacted)
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _LOG_SECRET_RE.sub(r"\1=[REDACTED]", redacted)
    return redacted


def redact_payload(value: Any) -> Any:
    """Recursively redact secret strings inside raw tool output dicts/lists."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_payload(item) for key, item in value.items()}
    return value


class FindingLocation(BaseModel):
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    url: str | None = None
    method: str | None = None
    parameter: str | None = None


class Evidence(BaseModel):
    evidence_id: str = Field(default_factory=lambda: str(uuid4()))
    finding_id: str | None = None
    kind: str
    redacted_request: str | None = None
    response_summary: str | None = None
    source_excerpt: str | None = None
    raw_artifact_ref: str | None = None
    analyzer: str | None = None
    tool_version: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid4()))
    project_id: str = "local"
    job_id: str = "local"
    title: str
    description: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    status: Literal[
        "CANDIDATE",
        "CONFIRMED",
        "NOT_CONFIRMED",
        "INCONCLUSIVE",
        "PATCHED",
        "VERIFIED",
        "UNRESOLVED",
    ] = "CANDIDATE"
    cwe_ids: list[str] = Field(default_factory=list)
    owasp_category: str | None = None
    language: str | None = None
    framework: str | None = None
    location: FindingLocation = Field(default_factory=FindingLocation)
    evidence: list[Evidence] = Field(default_factory=list)
    analyzer: str
    analyzer_rule_id: str | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_evidence: list[dict[str, Any]] = Field(default_factory=list)


def _dedupe_key(finding: Finding) -> tuple:
    """Only merge same rule, file, location and weakness; keep separate tool provenance."""
    return (
        finding.analyzer_rule_id,
        finding.location.path,
        finding.location.start_line,
        finding.location.end_line,
        tuple(sorted(finding.cwe_ids)),
    )


def _infer_framework(language: str | None, profile: Any) -> str | None:
    if profile is None:
        return None
    frameworks = getattr(profile, "frameworks", None) or []
    if language in {"python", "html"}:
        for name in ("Flask", "Django"):
            if name in frameworks:
                return name
    if language in {"javascript", "typescript"}:
        for name in ("Next.js", "Express", "React"):
            if name in frameworks:
                return name
    return None


def normalize_findings(
    raw_findings,
    *,
    project_id: str = "local",
    job_id: str = "local",
    profile=None,
) -> list[Finding]:
    """Normalize raw findings, redact secrets, dedupe conservatively, and prioritize."""
    normalized: dict[tuple, Finding] = {}
    for raw in raw_findings:
        path = raw.path.replace("\\", "/") if raw.path else None
        suffix = path.rsplit(".", 1)[-1].lower() if path and "." in path else ""
        language = raw.language or _language_for_extension(suffix) or (
            "generic" if raw.analyzer == "semgrep" else None
        )
        framework = raw.framework or _infer_framework(language, profile)
        finding_id = str(uuid4())
        redacted_raw = redact_payload(raw.raw_evidence)
        evidence = [
            Evidence(
                finding_id=finding_id,
                kind=item.get("kind", "analyzer"),
                redacted_request=item.get("redacted_request"),
                response_summary=item.get("response_summary"),
                source_excerpt=redact_secrets(item.get("source_excerpt")),
                raw_artifact_ref=item.get("raw_artifact_ref"),
                analyzer=raw.analyzer,
                tool_version=raw.raw_evidence.get("tool_version"),
                raw=redacted_raw if isinstance(redacted_raw, dict) else {},
            )
            for item in raw.evidence
        ]
        finding = Finding(
            finding_id=finding_id,
            project_id=project_id,
            job_id=job_id,
            title=redact_secrets(raw.title) or raw.title,
            description=redact_secrets(raw.message) or raw.message,
            severity=raw.severity if raw.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "MEDIUM",
            confidence=raw.confidence if raw.confidence in {"HIGH", "MEDIUM", "LOW"} else "MEDIUM",
            cwe_ids=list(dict.fromkeys(raw.cwe_ids)),
            owasp_category=raw.owasp_category,
            language=language,
            framework=framework,
            location=FindingLocation(path=path, start_line=raw.start_line, end_line=raw.end_line),
            evidence=evidence,
            analyzer=raw.analyzer,
            analyzer_rule_id=raw.rule_id,
            remediation=redact_secrets(raw.remediation),
            references=sorted(set(raw.references)),
            raw_evidence=[redacted_raw] if isinstance(redacted_raw, dict) else [],
        )
        key = _dedupe_key(finding)
        if key not in normalized:
            normalized[key] = finding
            continue
        existing = normalized[key]
        for ev in finding.evidence:
            ev.finding_id = existing.finding_id
        existing.evidence.extend(finding.evidence)
        existing.raw_evidence.extend(finding.raw_evidence)
        existing.references = sorted(set(existing.references + finding.references))
        if _severity_rank(finding.severity) > _severity_rank(existing.severity):
            existing.severity = finding.severity
        if _confidence_rank(finding.confidence) > _confidence_rank(existing.confidence):
            existing.confidence = finding.confidence
        if not existing.remediation:
            existing.remediation = finding.remediation

    return sorted(
        normalized.values(),
        key=lambda item: (
            -_severity_rank(item.severity),
            -_confidence_rank(item.confidence),
            item.location.path or "",
            item.location.start_line or 0,
            item.analyzer_rule_id or "",
        ),
    )


def _severity_rank(value: str) -> int:
    return {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}[value]


def _confidence_rank(value: str) -> int:
    return {"LOW": 0, "MEDIUM": 1, "HIGH": 2}[value]


def _language_for_extension(extension: str) -> str | None:
    from app.core.profiler.project_profiler import EXTENSION_LANGUAGES
    return EXTENSION_LANGUAGES.get("." + extension)
