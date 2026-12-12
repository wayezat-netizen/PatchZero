"""Benchmark manifest mapping and recall helper for Member 2 static analysis."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.core.findings.schema import Finding


def _normalize_manifest_file(vulnerable_file: str, lab_root_name: str = "target_lab") -> str:
    posix = vulnerable_file.replace("\\", "/")
    marker = f"/{lab_root_name}/"
    if marker in posix:
        return posix.split(marker, 1)[1]
    if posix.startswith(f"app/{lab_root_name}/"):
        return posix[len(f"app/{lab_root_name}/"):]
    return posix


def _lines_overlap(
    finding_start: int | None,
    finding_end: int | None,
    case_start: int,
    case_end: int,
    tolerance: int = 3,
) -> bool:
    if finding_start is None:
        return True
    f_end = finding_end or finding_start
    return not (f_end < case_start - tolerance or finding_start > case_end + tolerance)


def evaluate_against_benchmark(
    findings: list[Finding],
    manifest_path: Path,
    *,
    lab_root_name: str = "target_lab",
) -> dict[str, Any]:
    """Compare normalized candidate findings against Member 1's benchmark manifest."""
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    matched_cases: dict[str, list[str]] = {}
    missed_cases: list[str] = []

    for case in cases:
        case_id = str(case["case_id"])
        expected_file = _normalize_manifest_file(str(case["vulnerable_file"]), lab_root_name=lab_root_name)
        expected_cwe = str(case["cwe_id"])
        lines = case.get("vulnerable_lines") or {}
        c_start = int(lines.get("start", 1))
        c_end = int(lines.get("end", c_start))

        matches = []
        for finding in findings:
            f_path = (finding.location.path or "").replace("\\", "/")
            if f_path != expected_file and not f_path.endswith("/" + expected_file):
                continue
            if not _lines_overlap(finding.location.start_line, finding.location.end_line, c_start, c_end):
                continue
            if finding.cwe_ids and expected_cwe not in finding.cwe_ids:
                # Allow related CWE families reported by external tools (e.g. CWE-259/798, CWE-327/916, CWE-614/1004)
                related_pairs = {
                    ("CWE-798", "CWE-259"),
                    ("CWE-916", "CWE-327"),
                    ("CWE-614", "CWE-1004"),
                }
                pair_hit = any(
                    (expected_cwe, cwe) in related_pairs or (cwe, expected_cwe) in related_pairs
                    for cwe in finding.cwe_ids
                )
                if not pair_hit:
                    continue
            matches.append(finding.analyzer_rule_id or finding.analyzer)

        if matches:
            matched_cases[case_id] = sorted(set(matches))
        else:
            missed_cases.append(case_id)

    total = len(cases)
    detected_count = len(matched_cases)
    return {
        "benchmark_name": data.get("benchmark_name"),
        "total_cases": total,
        "detected_cases_count": detected_count,
        "candidate_recall": round(detected_count / total, 3) if total else 0.0,
        "matched_cases": matched_cases,
        "missed_cases": missed_cases,
        "raw_candidate_findings": len(findings),
    }
