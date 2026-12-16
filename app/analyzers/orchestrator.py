"""Runs configured analyzers and reports language-specific coverage honestly."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import time

from app.analyzers.base import AnalyzerAdapter, ScanConfig
from app.analyzers.bandit_adapter import BanditAdapter
from app.analyzers.builtin_rules import PatchZeroRuleAdapter
from app.analyzers.semgrep.adapter import AnalyzerError, SemgrepAdapter
from app.core.findings.schema import Finding, normalize_findings
from app.core.profiler.project_profiler import EXTENSION_LANGUAGES, ProjectProfile


@dataclass
class AnalyzerRun:
    analyzer: str
    status: str
    version: str | None
    duration_ms: int
    exit_code: int | None = None
    error_code: str | None = None
    error: str | None = None


@dataclass
class AnalysisReport:
    profile: dict
    findings: list[Finding]
    analyzer_runs: list[AnalyzerRun]
    coverage: dict

    def to_dict(self) -> dict:
        return {
            "profile": self.profile,
            "findings": [item.model_dump(mode="json") for item in self.findings],
            "analyzer_runs": [asdict(item) for item in self.analyzer_runs],
            "coverage": self.coverage,
        }


class AnalyzerOrchestrator:
    def __init__(self, adapters: list[AnalyzerAdapter] | None = None) -> None:
        self.adapters = adapters or [SemgrepAdapter(), BanditAdapter(), PatchZeroRuleAdapter()]

    def scan(self, workspace: Path, profile: ProjectProfile, *, project_id: str = "local", job_id: str = "local", timeout_seconds: int = 60) -> AnalysisReport:
        root = workspace.resolve()
        raw = []
        runs: list[AnalyzerRun] = []
        for adapter in self.adapters:
            relevant = _relevant_languages(adapter, profile.languages)
            if not relevant and adapter.name != "patchzero-builtin":
                runs.append(AnalyzerRun(adapter.name, "SKIPPED", None, 0, error="No eligible source files for this analyzer"))
                continue
            health = adapter.health_check()
            if not health.available:
                runs.append(AnalyzerRun(adapter.name, "UNAVAILABLE", health.version, 0, error=health.error))
                continue
            started = time.monotonic()
            try:
                items = adapter.scan(root, ScanConfig(timeout_seconds=timeout_seconds))
                raw.extend(items)
                runs.append(AnalyzerRun(adapter.name, "COMPLETED", health.version, round((time.monotonic() - started) * 1000), exit_code=getattr(adapter, "last_exit_code", 0)))
            except AnalyzerError as exc:
                runs.append(AnalyzerRun(adapter.name, "FAILED", health.version, round((time.monotonic() - started) * 1000), error_code=exc.code, error=str(exc)))
        deduped_raw = _drop_redundant_builtin(raw)
        return AnalysisReport(
            profile=profile.to_dict(), findings=normalize_findings(deduped_raw, project_id=project_id, job_id=job_id, profile=profile),
            analyzer_runs=runs, coverage=build_coverage(profile, self.adapters, runs),
        )


def _drop_redundant_builtin(raw_findings: list) -> list:
    external_keys: set[tuple[str | None, int | None, str]] = set()
    for item in raw_findings:
        if item.analyzer != "patchzero-builtin":
            for cwe in (item.cwe_ids or [""]):
                external_keys.add((item.path, item.start_line, str(cwe).upper()))
    if not external_keys:
        return raw_findings
    filtered = []
    for item in raw_findings:
        if item.analyzer == "patchzero-builtin":
            cwes = [str(c).upper() for c in (item.cwe_ids or [""])]
            if any((item.path, item.start_line, cwe) in external_keys for cwe in cwes):
                continue
        filtered.append(item)
    return filtered


def _relevant_languages(adapter: AnalyzerAdapter, languages: dict[str, int]) -> dict[str, int]:
    return {lang: count for lang, count in languages.items() if lang in adapter.supported_languages}


def build_coverage(profile: ProjectProfile, adapters: list[AnalyzerAdapter], runs: list[AnalyzerRun]) -> dict:
    run_by_name = {item.analyzer: item for item in runs}
    rows = {}
    for language, file_count in profile.languages.items():
        compatible = [a for a in adapters if language in a.supported_languages]
        successful = [a for a in compatible if run_by_name.get(a.name) and run_by_name[a.name].status == "COMPLETED"]
        eligible_files = set(profile.files_by_language.get(language, []))
        per_analyzer = {}
        files_analyzed: set[str] = set()
        for adapter in compatible:
            run = run_by_name.get(adapter.name)
            scanned = getattr(adapter, "last_scanned_files", set()) if run and run.status == "COMPLETED" else set()
            analyzed = eligible_files.intersection(scanned)
            files_analyzed.update(analyzed)
            per_analyzer[adapter.name] = {"status": run.status if run else "NOT_CONFIGURED", "files_analyzed": len(analyzed)}
        status = "SUPPORTED" if files_analyzed else ("PARTIALLY_SUPPORTED" if compatible else "NOT_ANALYZED")
        rows[language] = {
            "eligible_files": file_count,
            "files_analyzed": len(files_analyzed),
            "coverage_ratio": round(len(files_analyzed) / file_count, 3) if file_count else 0.0,
            "analyzers": per_analyzer,
            "status": status,
            "patch_capable": bool(files_analyzed and language in {"python", "html", "javascript", "typescript"}),
        }
    return {
        "languages": rows,
        "source_files": profile.source_file_count,
        "excluded_or_unrecognized_files": max(0, profile.file_count - profile.source_file_count),
        "truncated": profile.truncated,
        "note": "Files counted as eligible are extension-recognized; successful CLI completion does not prove every file parsed or every weakness is covered.",
    }
