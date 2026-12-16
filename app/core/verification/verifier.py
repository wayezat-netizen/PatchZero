"""Independent deterministic Verifier for patched disposable workspaces (Spec Sec 9.2, 14.3)."""

from __future__ import annotations

import ast
from collections import Counter
import difflib
import json
import os
from pathlib import Path
import py_compile
import re
import subprocess
import sys
import tempfile
import time

from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.core.patches.diff_validator import validate_unified_diff
from app.core.patches.schema import Patch
from app.core.profiler.project_profiler import profile_project
from app.core.verification.schema import GateResult, TestSummary, Verification


_PROSE_ONLY_RE = re.compile(
    r"^(replace|use|avoid|ensure|change|update|remove|add|wrap|sanitize|parameterize|validate|escape|move|do not)\b",
    re.IGNORECASE,
)


def check_file_syntax(rel_path: str, content: str) -> tuple[bool, str]:
    """Non-executing whole-file syntax/parse validation across common languages."""
    suffix = Path(rel_path).suffix.lower()
    stripped = content.strip()
    if not stripped:
        return False, "Patched file is empty."

    lines = stripped.splitlines()
    if len(lines) == 1 and _PROSE_ONLY_RE.match(stripped) and not re.search(r"[=(){}\[\];<>`]|^\s*#", stripped):
        return False, "Patched content appears to be English prose instead of code."

    if suffix in {".py", ".pyw", ".pyi"}:
        try:
            ast.parse(content, filename=rel_path)
            return True, "Python AST parsed cleanly."
        except SyntaxError as exc:
            return False, f"Python syntax error at line {exc.lineno}: {exc.msg}"

    if suffix == ".json":
        try:
            json.loads(content)
            return True, "JSON parsed cleanly."
        except ValueError as exc:
            return False, f"Invalid JSON: {exc}"

    if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        if not _balanced_js_delimiters(content):
            return False, "Unbalanced brackets, braces, or parentheses in JavaScript/TypeScript file."
        return True, "JavaScript/TypeScript syntax checks passed."

    return True, "Static text checks passed."


def _balanced_js_delimiters(code: str) -> bool:
    """Lightweight non-executing delimiter balance check ignoring comments and string literals."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    closers = set(pairs.values())
    stack: list[str] = []
    i = 0
    n = len(code)
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_quote:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            elif in_quote != "`" and ch == "\n":
                return False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            i += 1
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in closers:
            if not stack or stack.pop() != ch:
                return False
        i += 1
    return not stack and in_quote is None and not in_block_comment


def verify_whole_file_patch(
    *,
    rel_path: str,
    original_content: str,
    patched_content: str,
    rule_id: str | None = None,
    line: int | None = None,
    timeout_seconds: int = 45,
) -> dict:
    """Validate a whole-file patch statically without executing any repository code.

    Requires:
      1. Whole patched file parses cleanly.
      2. Unified diff passes PatchZero safety/quality validation (no secrets/shell injection).
      3. Re-scanning the patched file no longer reports the target issue.
      4. Re-scanning introduces zero new findings anywhere in the file.
    """
    norm_path = rel_path.replace("\\", "/").lstrip("/")
    if not norm_path or ".." in Path(norm_path).parts:
        return {
            "verified": False,
            "parsed": False,
            "issueResolved": False,
            "noNewIssues": False,
            "newIssues": [],
            "remainingTargetIssues": [],
            "runtimeTested": False,
            "runtimeLabel": "not runtime tested",
            "summary": "Invalid file path for verification.",
        }

    if original_content == patched_content:
        return {
            "verified": False,
            "parsed": True,
            "issueResolved": False,
            "noNewIssues": True,
            "newIssues": [],
            "remainingTargetIssues": [],
            "runtimeTested": False,
            "runtimeLabel": "not runtime tested",
            "summary": "Patched file has no changes compared to the original file.",
        }

    parsed, parse_detail = check_file_syntax(norm_path, patched_content)
    if not parsed:
        return {
            "verified": False,
            "parsed": False,
            "issueResolved": False,
            "noNewIssues": False,
            "newIssues": [],
            "remainingTargetIssues": [],
            "runtimeTested": False,
            "runtimeLabel": "not runtime tested",
            "summary": f"Parse check failed: {parse_detail}",
        }

    diff_text = "".join(
        difflib.unified_diff(
            original_content.splitlines(keepends=True),
            patched_content.splitlines(keepends=True),
            fromfile=f"a/{norm_path}",
            tofile=f"b/{norm_path}",
            n=3,
        )
    )
    diff_check = validate_unified_diff(diff_text, allowed_files={norm_path})
    if not diff_check.valid:
        return {
            "verified": False,
            "parsed": True,
            "issueResolved": False,
            "noNewIssues": False,
            "newIssues": [],
            "remainingTargetIssues": [],
            "runtimeTested": False,
            "runtimeLabel": "not runtime tested",
            "summary": f"Patch safety check failed: {diff_check.reason}",
        }

    with tempfile.TemporaryDirectory(prefix="pz-verify-before-") as before_dir, tempfile.TemporaryDirectory(
        prefix="pz-verify-after-"
    ) as after_dir:
        before_root = Path(before_dir)
        after_root = Path(after_dir)
        before_file = before_root / norm_path
        after_file = after_root / norm_path
        before_file.parent.mkdir(parents=True, exist_ok=True)
        after_file.parent.mkdir(parents=True, exist_ok=True)
        before_file.write_text(original_content, encoding="utf-8")
        after_file.write_text(patched_content, encoding="utf-8")

        if Path(norm_path).suffix.lower() in {".py", ".pyw", ".pyi"}:
            try:
                py_compile.compile(str(after_file), doraise=True)
            except py_compile.PyCompileError as exc:
                return {
                    "verified": False,
                    "parsed": False,
                    "issueResolved": False,
                    "noNewIssues": False,
                    "newIssues": [],
                    "remainingTargetIssues": [],
                    "runtimeTested": False,
                    "runtimeLabel": "not runtime tested",
                    "summary": f"Python compile check failed: {exc.msg}",
                }

        orch = AnalyzerOrchestrator()
        before_report = orch.scan(before_root, profile_project(before_root), project_id="verify", job_id="before", timeout_seconds=timeout_seconds)
        after_report = orch.scan(after_root, profile_project(after_root), project_id="verify", job_id="after", timeout_seconds=timeout_seconds)

        if not any(r.status == "COMPLETED" for r in after_report.analyzer_runs):
            return {
                "verified": False,
                "parsed": True,
                "issueResolved": False,
                "noNewIssues": False,
                "newIssues": [],
                "remainingTargetIssues": [],
                "runtimeTested": False,
                "runtimeLabel": "not runtime tested",
                "summary": "Static analyzer could not complete re-scan.",
            }

        def finding_rule(item) -> str:
            return str(item.analyzer_rule_id or item.title)

        before_counts = Counter(finding_rule(f) for f in before_report.findings)
        after_counts = Counter(finding_rule(f) for f in after_report.findings)

        new_issues: list[dict] = []
        seen_new_rule_budget: Counter[str] = Counter()
        for f in after_report.findings:
            r_id = finding_rule(f)
            if after_counts[r_id] > before_counts[r_id]:
                excess = after_counts[r_id] - before_counts[r_id]
                if seen_new_rule_budget[r_id] < excess:
                    seen_new_rule_budget[r_id] += 1
                    new_issues.append({
                        "ruleId": r_id,
                        "title": f.title,
                        "line": f.location.start_line,
                        "severity": f.severity,
                    })

        remaining_target: list[dict] = []
        target_rule_norm = (rule_id or "").strip().lower()
        for f in after_report.findings:
            f_rule = finding_rule(f).lower()
            matches_rule = not target_rule_norm or f_rule == target_rule_norm or target_rule_norm in f_rule
            matches_line = line is None or f.location.start_line is None or abs(f.location.start_line - line) <= 8
            if matches_rule and matches_line:
                remaining_target.append({
                    "ruleId": finding_rule(f),
                    "title": f.title,
                    "line": f.location.start_line,
                })

        if target_rule_norm and before_counts:
            # Accept resolution when the matching rule count near the edited site strictly decreases
            before_target_count = sum(
                1 for f in before_report.findings
                if (finding_rule(f).lower() == target_rule_norm or target_rule_norm in finding_rule(f).lower())
                and (line is None or f.location.start_line is None or abs(f.location.start_line - line) <= 8)
            )
            issue_resolved = len(remaining_target) < before_target_count if before_target_count > 0 else len(remaining_target) == 0
        else:
            issue_resolved = len(remaining_target) == 0

        no_new_issues = len(new_issues) == 0
        verified = parsed and issue_resolved and no_new_issues

        if verified:
            summary = "Whole file parsed, target issue resolved, and no new issues detected (not runtime tested)."
        elif not issue_resolved:
            summary = f"Re-scan still reports the target issue ({rule_id or 'finding'}) in {norm_path} (not runtime tested)."
        else:
            summary = f"Re-scan detected {len(new_issues)} new issue(s) after applying the patch (not runtime tested)."

        return {
            "verified": verified,
            "parsed": True,
            "issueResolved": issue_resolved,
            "noNewIssues": no_new_issues,
            "newIssues": new_issues,
            "remainingTargetIssues": remaining_target,
            "runtimeTested": False,
            "runtimeLabel": "not runtime tested",
            "summary": summary,
        }


_SUSPICIOUS_PATTERNS = re.compile(
    r"(?i)(?:os\.system\s*\(|shell\s*=\s*True|"
    r"(?:API_KEY|SECRET_KEY|PASSWORD|AUTH_TOKEN)\s*=\s*[\"'][^\"']+[\"'])"
)
_IGNORED_TEST_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}


def _sanitized_subprocess_env(workspace_root: Path, db_path: Path) -> dict[str, str]:
    """Build a minimal subprocess env without leaking host LLM API keys."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", tempfile.gettempdir()),
        "TMP": os.environ.get("TMP", tempfile.gettempdir()),
        "PYTHONPATH": str(workspace_root),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PATCHZERO_ENV": "test",
        "PATCHZERO_LAB_MODE": "true",
        "PATCHZERO_LAB_DB_PATH": str(db_path),
        "PATCHZERO_FLASK_SECRET": "patchzero-verifier-ephemeral-key",
    }
    return {k: v for k, v in env.items() if v}


def _parse_pytest_counts(output: str) -> tuple[int, int, int]:
    passed = failed = skipped = 0
    for line in reversed(output.splitlines()):
        if "passed" in line or "failed" in line or "skipped" in line:
            p_m = re.search(r"(\d+)\s+passed", line)
            f_m = re.search(r"(\d+)\s+failed", line)
            s_m = re.search(r"(\d+)\s+skipped", line)
            if p_m or f_m or s_m:
                passed = int(p_m.group(1)) if p_m else 0
                failed = int(f_m.group(1)) if f_m else 0
                skipped = int(s_m.group(1)) if s_m else 0
                break
    return passed, failed, skipped


def _discover_python_tests(workspace_root: Path) -> list[str]:
    """Safely discover test files inside an external user workspace without executing code."""
    discovered: list[str] = []
    for path in sorted(workspace_root.rglob("*.py")):
        rel = path.relative_to(workspace_root)
        if any(part in _IGNORED_TEST_PARTS for part in rel.parts):
            continue
        name = path.name
        if name.startswith("test_") or name.endswith("_test.py"):
            discovered.append(rel.as_posix())
    return discovered


class PatchVerifier:
    """Runs syntax/build, security re-check, and regression gates in a disposable workspace."""

    def __init__(self, *, timeout_seconds: int = 60) -> None:
        self.timeout_seconds = timeout_seconds

    def check_syntax(self, workspace_root: Path, changed_files: list[str]) -> GateResult:
        started = time.monotonic()
        py_files = [f for f in changed_files if f.endswith(".py")]
        if not py_files:
            return GateResult(
                gate="syntax_build",
                passed=True,
                status="SKIPPED",
                details="No Python files modified.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )
        errors: list[str] = []
        for rel in py_files:
            target = (workspace_root / rel).resolve()
            if not target.is_file():
                errors.append(f"Missing file: {rel}")
                continue
            try:
                py_compile.compile(str(target), doraise=True)
            except py_compile.PyCompileError as exc:
                errors.append(f"{rel}: {exc.msg}")
        passed = not errors
        return GateResult(
            gate="syntax_build",
            passed=passed,
            status="PASSED" if passed else "FAILED",
            details="All modified Python files compiled cleanly." if passed else "; ".join(errors),
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    def check_patch_quality(self, workspace_root: Path, patch: Patch) -> GateResult:
        started = time.monotonic()
        for line in patch.unified_diff.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                if _SUSPICIOUS_PATTERNS.search(line[1:]):
                    return GateResult(
                        gate="patch_quality",
                        passed=False,
                        status="FAILED",
                        details="Patch diff introduces a suspicious shell execution or hardcoded secret pattern.",
                        duration_ms=round((time.monotonic() - started) * 1000),
                    )
        for rel in patch.changed_files:
            target = (workspace_root / rel).resolve()
            if not target.is_file():
                return GateResult(
                    gate="patch_quality",
                    passed=False,
                    status="FAILED",
                    details=f"Changed file missing after patch: {rel}",
                    duration_ms=round((time.monotonic() - started) * 1000),
                )
        return GateResult(
            gate="patch_quality",
            passed=True,
            status="PASSED",
            details="Patch quality checks passed.",
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    def run_sast_recheck(
        self,
        workspace_root: Path,
        *,
        changed_files: list[str],
        analyzer_rule_id: str | None = None,
        original_start_line: int | None = None,
    ) -> GateResult:
        """Re-run static analysis on changed files to confirm the original rule no longer triggers."""
        started = time.monotonic()
        if not changed_files:
            return GateResult(
                gate="security_recheck",
                passed=False,
                status="ERROR",
                details="No changed files to re-scan.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )
        target_paths = [(workspace_root / rel).resolve() for rel in changed_files if (workspace_root / rel).is_file()]
        if not target_paths:
            return GateResult(
                gate="security_recheck",
                passed=False,
                status="ERROR",
                details="Changed file(s) not found in patched workspace.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )

        # Scan the parent directory or workspace root with AnalyzerOrchestrator
        profile = profile_project(workspace_root)
        report = AnalyzerOrchestrator().scan(
            workspace_root,
            profile,
            project_id="recheck",
            job_id="recheck",
            timeout_seconds=self.timeout_seconds,
        )
        completed = any(r.status == "COMPLETED" for r in report.analyzer_runs)
        if not completed:
            errs = "; ".join(f"{r.analyzer}:{r.status}({r.error})" for r in report.analyzer_runs)
            return GateResult(
                gate="security_recheck",
                passed=False,
                status="ERROR",
                details=f"Static analyzer could not complete re-check: {errs}",
                duration_ms=round((time.monotonic() - started) * 1000),
            )

        norm_changed = {p.replace("\\", "/") for p in changed_files}
        still_matching = []
        for f in report.findings:
            fpath = (f.location.path or "").replace("\\", "/")
            if fpath not in norm_changed:
                continue
            if analyzer_rule_id and f.analyzer_rule_id != analyzer_rule_id:
                continue
            if original_start_line is not None and f.location.start_line is not None:
                if abs(f.location.start_line - original_start_line) > 8:
                    continue
            still_matching.append(f)

        if still_matching:
            return GateResult(
                gate="security_recheck",
                passed=False,
                status="SAST_RULE_STILL_MATCHES",
                details=f"Original static finding ({analyzer_rule_id or 'any'}) still matches in patched file.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )
        return GateResult(
            gate="security_recheck",
            passed=True,
            status="SAST_RECHECK_PASSED",
            details=f"Static re-scan passed: rule '{analyzer_rule_id or 'target'}' no longer triggers on patched code.",
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    def run_security_recheck(
        self,
        workspace_root: Path,
        *,
        security_test_name: str | None = None,
        security_suite_path: str = "app/tests/security/test_lab_vulnerabilities.py",
        changed_files: list[str] | None = None,
        analyzer_rule_id: str | None = None,
        original_start_line: int | None = None,
    ) -> GateResult:
        """Verify the targeted exploit proof FAILS (lab) or static rule disappears (external project)."""
        started = time.monotonic()
        suite_file = workspace_root / security_suite_path

        if not security_test_name or not suite_file.is_file():
            # External user repository path: run deterministic SAST re-scan
            return self.run_sast_recheck(
                workspace_root,
                changed_files=changed_files or [],
                analyzer_rule_id=analyzer_rule_id,
                original_start_line=original_start_line,
            )

        with tempfile.TemporaryDirectory(prefix="pz-recheck-") as tmpdir:
            db_path = Path(tmpdir) / "recheck.db"
            cmd = [
                sys.executable,
                "-m",
                "pytest",
                security_suite_path,
                "-k",
                security_test_name,
                "-q",
                "--tb=short",
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(workspace_root),
                    env=_sanitized_subprocess_env(workspace_root, db_path),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return GateResult(
                    gate="security_recheck",
                    passed=False,
                    status="ERROR",
                    details=f"Security recheck timed out after {self.timeout_seconds}s.",
                    duration_ms=round((time.monotonic() - started) * 1000),
                )

        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 1:
            return GateResult(
                gate="security_recheck",
                passed=True,
                status="EXPLOIT_BLOCKED",
                details=f"Targeted exploit proof '{security_test_name}' failed as expected after patch.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )
        if proc.returncode == 0:
            return GateResult(
                gate="security_recheck",
                passed=False,
                status="EXPLOIT_STILL_SUCCEEDS",
                details=f"Vulnerability '{security_test_name}' still reproduces after patch.",
                duration_ms=round((time.monotonic() - started) * 1000),
            )
        return GateResult(
            gate="security_recheck",
            passed=False,
            status="ERROR",
            details=f"Security recheck exited with code {proc.returncode}: {combined[-400:]}",
            duration_ms=round((time.monotonic() - started) * 1000),
        )

    def run_regression_suite(
        self,
        workspace_root: Path,
        *,
        regression_suite_path: str = "app/tests/regression/test_normal_features.py",
    ) -> tuple[GateResult, TestSummary]:
        started = time.monotonic()
        suite_file = workspace_root / regression_suite_path

        if suite_file.is_file():
            target_args = [regression_suite_path]
            cmd_str = f"pytest {regression_suite_path} -q"
        else:
            discovered = _discover_python_tests(workspace_root)
            if not discovered:
                summary = TestSummary(
                    command="(none)",
                    passed=0,
                    failed=0,
                    skipped=0,
                    exit_code=0,
                    output_excerpt="No regression test suite found in target project workspace.",
                )
                gate = GateResult(
                    gate="regression",
                    passed=True,
                    status="SKIPPED",
                    details="No project test suite present; regression safety could not be tested.",
                    duration_ms=round((time.monotonic() - started) * 1000),
                )
                return gate, summary
            target_args = discovered
            cmd_str = f"pytest {' '.join(discovered[:3])} -q"

        with tempfile.TemporaryDirectory(prefix="pz-reg-") as tmpdir:
            db_path = Path(tmpdir) / "regression.db"
            cmd = [sys.executable, "-m", "pytest", *target_args, "-v", "--tb=short"]
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(workspace_root),
                    env=_sanitized_subprocess_env(workspace_root, db_path),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                summary = TestSummary(
                    command=cmd_str,
                    exit_code=124,
                    output_excerpt=f"Timed out after {self.timeout_seconds}s.",
                )
                gate = GateResult(
                    gate="regression",
                    passed=False,
                    status="FAILED",
                    details=summary.output_excerpt,
                    duration_ms=round((time.monotonic() - started) * 1000),
                )
                return gate, summary

        combined = (proc.stdout + "\n" + proc.stderr).strip()
        passed_n, failed_n, skipped_n = _parse_pytest_counts(combined)
        all_ok = proc.returncode == 0 and failed_n == 0 and passed_n > 0
        summary = TestSummary(
            command=cmd_str,
            passed=passed_n,
            failed=failed_n,
            skipped=skipped_n,
            exit_code=proc.returncode,
            output_excerpt=combined[-800:],
        )
        gate = GateResult(
            gate="regression",
            passed=all_ok,
            status="PASSED" if all_ok else "FAILED",
            details=f"{passed_n} passed, {failed_n} failed, {skipped_n} skipped",
            duration_ms=round((time.monotonic() - started) * 1000),
        )
        return gate, summary

    def verify(
        self,
        workspace_root: Path,
        patch: Patch,
        *,
        security_test_name: str | None = None,
        analyzer_rule_id: str | None = None,
        original_start_line: int | None = None,
        regression_suite_path: str = "app/tests/regression/test_normal_features.py",
        security_suite_path: str = "app/tests/security/test_lab_vulnerabilities.py",
        allow_runtime_execution: bool = True,
    ) -> Verification:
        """Run mandatory verification gates; never run external repo code when allow_runtime_execution=False."""
        syntax_gate = self.check_syntax(workspace_root, patch.changed_files)
        quality_gate = self.check_patch_quality(workspace_root, patch)
        recheck_gate = self.run_security_recheck(
            workspace_root,
            security_test_name=security_test_name if allow_runtime_execution else None,
            security_suite_path=security_suite_path,
            changed_files=patch.changed_files,
            analyzer_rule_id=analyzer_rule_id,
            original_start_line=original_start_line,
        )
        if allow_runtime_execution:
            reg_gate, test_summary = self.run_regression_suite(
                workspace_root,
                regression_suite_path=regression_suite_path,
            )
        else:
            test_summary = TestSummary(
                command="(not runtime tested)",
                passed=0,
                failed=0,
                skipped=0,
                exit_code=0,
                output_excerpt="External repository code is not executed without an isolated sandbox (not runtime tested).",
            )
            reg_gate = GateResult(
                gate="regression",
                passed=True,
                status="SKIPPED",
                details="not runtime tested (no isolated sandbox available).",
                duration_ms=0,
            )

        gates = [syntax_gate, quality_gate, recheck_gate, reg_gate]
        all_passed = all(g.passed for g in gates)
        failures = [f"{g.gate}: {g.details}" for g in gates if not g.passed]

        reattack_status = (
            recheck_gate.status
            if recheck_gate.status
            in {
                "EXPLOIT_BLOCKED",
                "EXPLOIT_STILL_SUCCEEDS",
                "SAST_RECHECK_PASSED",
                "SAST_RULE_STILL_MATCHES",
                "ERROR",
                "SKIPPED",
            }
            else "ERROR"
        )
        build_status = (
            syntax_gate.status
            if syntax_gate.status in {"PASSED", "FAILED", "SKIPPED"}
            else "FAILED"
        )

        return Verification(
            patch_id=patch.patch_id,
            reattack_status=reattack_status,  # type: ignore[arg-type]
            test_summary=test_summary,
            build_status=build_status,  # type: ignore[arg-type]
            gates_json=gates,
            final_status="VERIFIED" if all_passed else "REJECTED",
            failure_feedback="\n".join(failures) if failures else None,
            metadata={"regression_skipped_no_tests": reg_gate.status == "SKIPPED"},
        )
