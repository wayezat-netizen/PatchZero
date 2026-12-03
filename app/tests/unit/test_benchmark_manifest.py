"""Unit tests validating the PatchZero benchmark manifest and case YAML files."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_PATH = REPO_ROOT / "app" / "data" / "benchmark" / "manifest.yaml"
CASES_DIR = REPO_ROOT / "app" / "data" / "benchmark" / "cases"


def test_manifest_schema_and_case_completeness() -> None:
    """Verify 15-20 cases exist with unique IDs, CWE mappings, valid lines, and tests."""
    assert MANIFEST_PATH.is_file(), f"Missing manifest at {MANIFEST_PATH}"
    manifest = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    cases = manifest["cases"]

    assert 15 <= len(cases) <= 20
    assert manifest["total_cases"] == len(cases)

    seen_ids: set[str] = set()
    test_functions_cache: dict[Path, set[str]] = {}

    for case in cases:
        case_id = case["case_id"]
        assert re.fullmatch(r"V\d{2}", case_id), f"Invalid case_id: {case_id}"
        assert case_id not in seen_ids, f"Duplicate case_id: {case_id}"
        seen_ids.add(case_id)

        assert re.fullmatch(r"CWE-\d+", case["cwe_id"]), f"Invalid CWE: {case['cwe_id']}"
        for required_field in (
            "title",
            "description",
            "vulnerable_file",
            "vulnerable_lines",
            "expected_safe_proof",
            "fix_expectation",
            "test_file",
            "test_name",
        ):
            assert case.get(required_field), f"Missing {required_field} on {case_id}"

        target_file = REPO_ROOT / case["vulnerable_file"]
        assert target_file.is_file(), f"Missing vulnerable_file for {case_id}: {target_file}"
        line_count = len(target_file.read_text(encoding="utf-8").splitlines())
        start_line = int(case["vulnerable_lines"]["start"])
        end_line = int(case["vulnerable_lines"]["end"])
        assert 1 <= start_line <= end_line <= line_count, (
            f"Invalid line range {start_line}-{end_line} for {target_file} ({line_count} lines)"
        )

        # Verify synced per-case YAML file exists
        case_yaml = CASES_DIR / f"{case_id}.yaml"
        assert case_yaml.is_file(), f"Missing per-case YAML {case_yaml}"
        loaded_case = yaml.safe_load(case_yaml.read_text(encoding="utf-8"))
        assert loaded_case["case_id"] == case_id
        assert loaded_case["cwe_id"] == case["cwe_id"]

        # Verify referenced test function exists
        test_file = REPO_ROOT / case["test_file"]
        assert test_file.is_file(), f"Missing test_file {test_file}"
        if test_file not in test_functions_cache:
            tree = ast.parse(test_file.read_text(encoding="utf-8"))
            test_functions_cache[test_file] = {
                node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
            }
        assert case["test_name"] in test_functions_cache[test_file], (
            f"Missing test {case['test_name']} in {test_file}"
        )
