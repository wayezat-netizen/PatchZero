"""Bandit adapter, run only when Python source is present."""

from __future__ import annotations

import json
from pathlib import Path

from app.analyzers.base import AnalyzerError, RawFinding, ScanConfig, ToolHealth, ToolRunner


class BanditAdapter:
    name = "bandit"
    supported_languages = {"python"}

    def __init__(self, executable: str = "bandit") -> None:
        self.executable = executable
        self._runner = ToolRunner(executable, "Bandit")
        self._cached_version: str | None = None
        self.last_exit_code: int | None = None
        self.last_scanned_files: set[str] = set()

    def is_available(self) -> bool:
        return self.health_check().available

    def health_check(self) -> ToolHealth:
        try:
            result = self._runner._run([self.executable, "--version"], 10)
            if result.returncode:
                return ToolHealth(self.name, False, error=result.stderr.strip() or "version check failed")
            version = (result.stdout or result.stderr).strip()
            self._cached_version = version
            return ToolHealth(self.name, True, version=version)
        except AnalyzerError as exc:
            return ToolHealth(self.name, False, error=f"{exc.code}: {exc}")

    def scan(self, workspace: Path, config: ScanConfig) -> list[RawFinding]:
        root = workspace.resolve()
        if not root.is_dir():
            raise AnalyzerError("INVALID_WORKSPACE", f"Workspace is not a directory: {workspace}")
        files = list(root.rglob("*.py"))
        if not files:
            self.last_exit_code = 0
            self.last_scanned_files = set()
            return []
        result = self._runner._run([self.executable, "-r", str(root), "-f", "json", "-q"], config.timeout_seconds)
        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise AnalyzerError("INVALID_OUTPUT", "Bandit did not return valid JSON") from exc
        if result.returncode not in (0, 1):
            raise AnalyzerError("PROCESS_ERROR", result.stderr.strip() or f"Bandit exited {result.returncode}")
        self.last_exit_code = result.returncode
        self.last_scanned_files = {
            _relative_path(path, root) for path in payload.get("metrics", {}) if path != "_totals"
        }
        version = self._cached_version or self.health_check().version
        findings = []
        for item in payload.get("results", []):
            raw_path = Path(item.get("filename", ""))
            try:
                relative = raw_path.resolve().relative_to(root).as_posix()
            except (ValueError, OSError):
                relative = raw_path.as_posix()
            issue_cwe = (item.get("issue_cwe") or {}).get("id")
            findings.append(RawFinding(
                analyzer=self.name,
                rule_id=str(item.get("test_id", "unknown")),
                title=str(item.get("issue_text", "Bandit finding")),
                message=str(item.get("issue_text", "Bandit finding")),
                severity=_severity(item.get("issue_severity")),
                confidence=str(item.get("issue_confidence", "MEDIUM")).upper(),
                path=relative or None,
                start_line=item.get("line_number"),
                end_line=item.get("line_number"),
                cwe_ids=[f"CWE-{issue_cwe}"] if issue_cwe else [],
                language="python",
                remediation=item.get("more_info"),
                references=[item["more_info"]] if item.get("more_info") else [],
                evidence=[{"kind": "source", "source_excerpt": item.get("code", "")}],
                raw_evidence={
                    "tool": self.name,
                    "tool_version": version,
                    "exit_code": result.returncode,
                    "result": item,
                },
            ))
        return findings


def _severity(value: str | None) -> str:
    return {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}.get(str(value).upper(), "INFO")


def _relative_path(path: str, root: Path) -> str:
    candidate = Path(path)
    try:
        return candidate.resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        parts = candidate.parts
        positions = [index for index, part in enumerate(parts) if part.casefold() == root.name.casefold()]
        if positions and positions[-1] + 1 < len(parts):
            return Path(*parts[positions[-1] + 1:]).as_posix()
        return candidate.as_posix()
