"""Independent deterministic Verifier for patched disposable workspaces (Spec Sec 9.2, 14.3)."""

from __future__ import annotations

import os
from pathlib import Path
import py_compile
import re
import subprocess
import sys
import tempfile
import time

from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.core.patches.schema import Patch
from app.core.profiler.project_profiler import profile_project
from app.core.verification.schema import GateResult, TestSummary, Verification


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
    ) -> Verification:
        """Run all mandatory verification gates; accept ONLY if all pass."""
        syntax_gate = self.check_syntax(workspace_root, patch.changed_files)
        quality_gate = self.check_patch_quality(workspace_root, patch)
        recheck_gate = self.run_security_recheck(
            workspace_root,
            security_test_name=security_test_name,
            security_suite_path=security_suite_path,
            changed_files=patch.changed_files,
            analyzer_rule_id=analyzer_rule_id,
            original_start_line=original_start_line,
        )
        reg_gate, test_summary = self.run_regression_suite(
            workspace_root,
            regression_suite_path=regression_suite_path,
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
