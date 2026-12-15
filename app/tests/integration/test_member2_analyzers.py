"""Integration tests for Member 2 static analysis adapters and target lab scan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.analyzers.bandit_adapter import BanditAdapter
from app.analyzers.base import ScanConfig
from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.analyzers.semgrep.adapter import SemgrepAdapter
from app.core.findings.benchmark import evaluate_against_benchmark
from app.core.findings.schema import normalize_findings
from app.core.profiler.project_profiler import profile_project


REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_LAB = REPO_ROOT / "app" / "target_lab"
MANIFEST_PATH = REPO_ROOT / "app" / "data" / "benchmark" / "manifest.yaml"


def test_bandit_adapter_real_scan_on_target_lab() -> None:
    adapter = BanditAdapter()
    health = adapter.health_check()
    if not health.available:
        pytest.skip(f"Bandit unavailable in test environment: {health.error}")

    raw_findings = adapter.scan(TARGET_LAB, ScanConfig(timeout_seconds=30))
    assert len(raw_findings) >= 4
    assert adapter.last_exit_code in (0, 1)
    assert len(adapter.last_scanned_files) >= 10

    normalized = normalize_findings(
        raw_findings,
        project_id="patchzero-lab",
        job_id="it-bandit",
        profile=profile_project(TARGET_LAB),
    )
    assert all(f.status == "CANDIDATE" for f in normalized)
    assert all(f.framework == "Flask" for f in normalized if f.language == "python")
    # Ensure secret values from B105 are redacted in normalized findings
    serialized = json.dumps([f.model_dump(mode="json") for f in normalized])
    assert "pz_lab_hardcoded_secret_key_9f8a7b6c5d" not in serialized
    assert "admin123" not in serialized


def test_bandit_adapter_skips_non_python_workspace(tmp_path: Path) -> None:
    (tmp_path / "index.js").write_text("console.log('ok');\n", encoding="utf-8")
    adapter = BanditAdapter()
    assert adapter.scan(tmp_path, ScanConfig()) == []


def test_orchestrator_runs_against_target_lab_and_builds_coverage() -> None:
    profile = profile_project(TARGET_LAB)
    assert profile.languages["python"] >= 20
    assert profile.languages["html"] >= 10
    assert "Flask" in profile.frameworks
    assert "Python" in profile.manifests

    orchestrator = AnalyzerOrchestrator()
    report = orchestrator.scan(TARGET_LAB, profile, project_id="patchzero-lab", job_id="it-orch", timeout_seconds=45)
    runs_by_name = {r.analyzer: r for r in report.analyzer_runs}
    assert "semgrep" in runs_by_name
    assert "bandit" in runs_by_name

    if runs_by_name["bandit"].status == "COMPLETED":
        assert report.coverage["languages"]["python"]["files_analyzed"] >= 10
        assert report.coverage["languages"]["python"]["status"] == "SUPPORTED"
        assert len(report.findings) >= 4


def test_semgrep_adapter_real_scan_against_target_lab_and_benchmark() -> None:
    adapter = SemgrepAdapter()
    health = adapter.health_check()
    if not health.available:
        pytest.skip(f"Semgrep unavailable in current environment: {health.error}")

    profile = profile_project(TARGET_LAB)
    raw = adapter.scan(TARGET_LAB, ScanConfig(timeout_seconds=60))
    findings = normalize_findings(raw, project_id="patchzero-lab", job_id="it-semgrep", profile=profile)
    summary = evaluate_against_benchmark(findings, MANIFEST_PATH)
    assert summary["detected_cases_count"] >= 14, f"Unexpectedly low recall: {summary}"


def test_semgrep_adapter_scans_gitignored_workspace(tmp_path: Path) -> None:
    adapter = SemgrepAdapter()
    health = adapter.health_check()
    if not health.available:
        pytest.skip(f"Semgrep unavailable in current environment: {health.error}")

    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text("artifacts/\n", encoding="utf-8")
    workspace = tmp_path / "artifacts" / "proj-1" / "original"
    workspace.mkdir(parents=True)
    (workspace / "app.js").write_text('const API_KEY = "sk_test_123456";\n', encoding="utf-8")

    findings = adapter.scan(workspace, ScanConfig(timeout_seconds=30))
    assert "app.js" in adapter.last_scanned_files
    assert len(findings) >= 1
