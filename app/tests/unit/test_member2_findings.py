from pathlib import Path
import json
import subprocess

import yaml

from app.analyzers.bandit_adapter import BanditAdapter
from app.analyzers.base import AnalyzerError, RawFinding, ScanConfig, ToolHealth
from app.analyzers.semgrep.adapter import SemgrepAdapter
from app.core.findings.benchmark import evaluate_against_benchmark
from app.core.findings.schema import normalize_findings, redact_secrets
from app.core.profiler.project_profiler import ProjectProfile


def test_normalizer_preserves_canonical_fields_and_tool_evidence() -> None:
    raw = RawFinding(
        analyzer="semgrep",
        rule_id="rule-a",
        title="Possible issue",
        message="Evidence-backed message",
        severity="HIGH",
        confidence="MEDIUM",
        path="routes/auth.py",
        start_line=10,
        end_line=11,
        cwe_ids=["CWE-89"],
        evidence=[{"kind": "source", "source_excerpt": "execute(user_input)"}],
        raw_evidence={"tool_version": "1.2", "result": {"check_id": "rule-a"}},
    )
    finding = normalize_findings([raw], project_id="p1", job_id="j1")[0]
    data = finding.model_dump()
    assert data["project_id"] == "p1" and data["job_id"] == "j1"
    assert data["status"] == "CANDIDATE"
    assert data["location"]["start_line"] == 10
    assert data["language"] == "python"
    assert data["raw_evidence"][0]["result"]["check_id"] == "rule-a"
    # Canonical Evidence fields from Sec 11.4
    ev = data["evidence"][0]
    assert ev["evidence_id"]
    assert ev["finding_id"] == data["finding_id"]
    assert "redacted_request" in ev
    assert "response_summary" in ev
    assert "raw_artifact_ref" in ev


def test_dedupe_requires_same_rule_location_and_weakness_and_keeps_provenance() -> None:
    def raw(analyzer: str, line: int = 8) -> RawFinding:
        return RawFinding(
            analyzer=analyzer,
            rule_id="same-rule",
            title="Issue",
            message="Issue",
            severity="MEDIUM",
            confidence="LOW",
            path="a.py",
            start_line=line,
            end_line=line,
            cwe_ids=["CWE-89"],
            raw_evidence={"tool": analyzer},
        )

    findings = normalize_findings([raw("semgrep"), raw("bandit"), raw("semgrep", 9)])
    assert len(findings) == 2
    merged = next(item for item in findings if item.location.start_line == 8)
    assert {item["tool"] for item in merged.raw_evidence} == {"semgrep", "bandit"}


def test_secret_redaction_masks_credentials_in_snippets_and_messages() -> None:
    snippet = 'LAB_TOKEN_SIGNING_SECRET = "pz_lab_hardcoded_secret_key_9f8a7b6c5d"'
    assert "[REDACTED]" in (redact_secrets(snippet) or "")
    assert "pz_lab_hardcoded_secret_key_9f8a7b6c5d" not in (redact_secrets(snippet) or "")

    raw = RawFinding(
        analyzer="bandit",
        rule_id="B105",
        title="Possible hardcoded password: 'supersecret123'",
        message="Possible hardcoded password: 'supersecret123'",
        severity="LOW",
        confidence="MEDIUM",
        path="database.py",
        start_line=23,
        end_line=23,
        cwe_ids=["CWE-259"],
        evidence=[{"kind": "source", "source_excerpt": 'password = "supersecret123"'}],
        raw_evidence={"tool_version": "1.9", "result": {"code": 'API_KEY = "tok-xyz-999"'}},
    )
    finding = normalize_findings([raw])[0]
    assert "supersecret123" not in finding.title
    assert "supersecret123" not in (finding.evidence[0].source_excerpt or "")
    assert "tok-xyz-999" not in json.dumps(finding.raw_evidence)


def test_normalizer_infers_framework_and_prioritizes_severity_and_confidence() -> None:
    profile = ProjectProfile(
        root=".",
        file_count=2,
        source_file_count=2,
        languages={"python": 2},
        files_by_language={"python": ["a.py", "b.py"]},
        frameworks=["Flask"],
        manifests=["Python"],
        test_command_hints=[],
        excluded_file_count=0,
    )
    low = RawFinding(
        analyzer="semgrep",
        rule_id="r-low",
        title="Low",
        message="Low",
        severity="LOW",
        confidence="HIGH",
        path="a.py",
        start_line=1,
        end_line=1,
    )
    crit = RawFinding(
        analyzer="semgrep",
        rule_id="r-crit",
        title="Crit",
        message="Crit",
        severity="CRITICAL",
        confidence="MEDIUM",
        path="b.py",
        start_line=2,
        end_line=2,
    )
    findings = normalize_findings([low, crit], profile=profile)
    assert [f.analyzer_rule_id for f in findings] == ["r-crit", "r-low"]
    assert findings[0].framework == "Flask"


def test_parser_and_timeout_errors_are_clear(monkeypatch, tmp_path) -> None:
    adapter = SemgrepAdapter()
    monkeypatch.setattr(adapter, "_run", lambda *a, **kw: subprocess.CompletedProcess([], 0, "not json", ""))
    try:
        adapter.scan(tmp_path, ScanConfig(rules_path=Path(__file__).parents[2] / "analyzers" / "semgrep" / "rules"))
    except AnalyzerError as exc:
        assert exc.code == "INVALID_OUTPUT"
    else:
        raise AssertionError("malformed tool output should be explicit")


def test_semgrep_timeout_is_reported(monkeypatch) -> None:
    adapter = SemgrepAdapter()

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs.get("timeout", 0))

    monkeypatch.setattr(subprocess, "run", timeout)
    try:
        adapter._run(["semgrep", "--version"], 3)
    except AnalyzerError as exc:
        assert exc.code == "TIMEOUT"
        assert "Semgrep" in str(exc)
    else:
        raise AssertionError("timeout should be reported")


def test_missing_executables_report_tool_unavailable_with_correct_tool_name() -> None:
    semgrep = SemgrepAdapter(executable="nonexistent-semgrep-cli-xyz")
    bandit = BanditAdapter(executable="nonexistent-bandit-cli-xyz")

    s_health = semgrep.health_check()
    b_health = bandit.health_check()

    assert not s_health.available
    assert "TOOL_UNAVAILABLE" in (s_health.error or "")
    assert "Semgrep" in (s_health.error or "")

    assert not b_health.available
    assert "TOOL_UNAVAILABLE" in (b_health.error or "")
    assert "Bandit" in (b_health.error or "")
    assert "Semgrep" not in (b_health.error or "")


def test_semgrep_json_parser_keeps_rule_cwe_and_precise_location(monkeypatch, tmp_path) -> None:
    result = {
        "check_id": "test.rule",
        "path": str(tmp_path / "auth.py"),
        "start": {"line": 14},
        "end": {"line": 15},
        "extra": {
            "message": "A test finding",
            "lines": "danger()",
            "severity": "ERROR",
            "metadata": {"cwe": "CWE-89", "confidence": "HIGH", "fix": "bind values"},
        },
    }
    adapter = SemgrepAdapter()
    monkeypatch.setattr(
        adapter,
        "_run",
        lambda *a, **kw: subprocess.CompletedProcess([], 1, json.dumps({"results": [result], "errors": []}), ""),
    )
    monkeypatch.setattr(adapter, "health_check", lambda: ToolHealth("semgrep", True, "test-version"))
    findings = adapter.scan(tmp_path, ScanConfig(rules_path=Path(__file__).parents[2] / "analyzers" / "semgrep" / "rules"))
    assert len(findings) == 1
    assert findings[0].path == "auth.py"
    assert findings[0].start_line == 14 and findings[0].end_line == 15
    assert findings[0].cwe_ids == ["CWE-89"]
    assert findings[0].raw_evidence["result"]["check_id"] == "test.rule"
    assert adapter.last_exit_code == 1


def test_bandit_json_parser_preserves_cwe_and_raw_result(monkeypatch, tmp_path) -> None:
    (tmp_path / "sample.py").write_text("print('sample')\n", encoding="utf-8")
    result = {
        "filename": str(tmp_path / "sample.py"),
        "test_id": "B602",
        "issue_text": "shell=True",
        "issue_severity": "HIGH",
        "issue_confidence": "HIGH",
        "line_number": 7,
        "issue_cwe": {"id": 78},
        "code": "shell=True",
    }
    adapter = BanditAdapter()
    monkeypatch.setattr(
        adapter._runner,
        "_run",
        lambda *a, **kw: subprocess.CompletedProcess([], 1, json.dumps({"results": [result], "metrics": {}}), ""),
    )
    monkeypatch.setattr(adapter, "health_check", lambda: ToolHealth("bandit", True, "test-version"))
    findings = adapter.scan(tmp_path, ScanConfig())
    assert findings[0].path == "sample.py"
    assert findings[0].cwe_ids == ["CWE-78"]
    assert findings[0].raw_evidence["result"]["test_id"] == "B602"
    assert adapter.last_exit_code == 1


def test_semgrep_rule_files_have_valid_schema_and_metadata() -> None:
    rules_dir = Path(__file__).parents[2] / "analyzers" / "semgrep" / "rules"
    yaml_files = sorted(rules_dir.glob("*.yaml"))
    assert len(yaml_files) >= 2
    rule_ids: set[str] = set()
    for path in yaml_files:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(doc.get("rules"), list) and doc["rules"], f"Empty rules in {path.name}"
        for rule in doc["rules"]:
            assert rule["id"] not in rule_ids
            rule_ids.add(rule["id"])
            assert rule.get("message")
            assert rule.get("severity") in {"CRITICAL", "ERROR", "HIGH", "WARNING", "MEDIUM", "LOW", "INFO"}
            assert rule.get("languages")
            meta = rule.get("metadata") or {}
            assert meta.get("cwe")
            assert meta.get("remediation")
            assert meta.get("references")
    assert "patchzero.python.sqli-string-format" in rule_ids
    assert "patchzero.html.jinja-safe-filter" in rule_ids
    assert "patchzero.js.eval-injection" in rule_ids


def test_benchmark_evaluation_maps_findings_against_manifest() -> None:
    manifest_path = Path(__file__).parents[2] / "data" / "benchmark" / "manifest.yaml"
    raw = RawFinding(
        analyzer="semgrep",
        rule_id="patchzero.python.sqli-string-format",
        title="SQLi",
        message="SQLi",
        severity="CRITICAL",
        confidence="HIGH",
        path="vulnerable_routes/auth_routes.py",
        start_line=72,
        end_line=76,
        cwe_ids=["CWE-89"],
    )
    findings = normalize_findings([raw])
    summary = evaluate_against_benchmark(findings, manifest_path)
    assert summary["total_cases"] == 18
    assert summary["detected_cases_count"] == 1
    assert "V01" in summary["matched_cases"]
    assert summary["candidate_recall"] > 0.0
