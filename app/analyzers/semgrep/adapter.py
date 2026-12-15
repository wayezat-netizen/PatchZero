"""Semgrep CLI adapter using local rules and machine-readable JSON."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

from app.analyzers.base import AnalyzerError, RawFinding, ScanConfig, ToolHealth, ToolRunner


class SemgrepAdapter:
    name = "semgrep"
    # Shipped local rules cover Python, HTML/Jinja2 templates, and JS/TS patterns.
    # Other Semgrep-parseable languages remain NOT_ANALYZED until dedicated rules ship.
    supported_languages = {"python", "html", "javascript", "typescript"}

    def __init__(self, executable: str = "semgrep") -> None:
        self.executable = executable
        self._runner = ToolRunner(executable, "Semgrep")
        self._cached_version: str | None = None
        self.last_exit_code: int | None = None
        self.last_scanned_files: set[str] = set()

    def _run(self, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        return self._runner._run(args, timeout)

    def is_available(self) -> bool:
        return self.health_check().available

    def health_check(self) -> ToolHealth:
        try:
            result = self._run([self.executable, "--version"], 30)
            if result.returncode:
                return ToolHealth(self.name, False, error=result.stderr.strip() or "version check failed")
            version = result.stdout.strip()
            self._cached_version = version
            return ToolHealth(self.name, True, version=version)
        except AnalyzerError as exc:
            return ToolHealth(self.name, False, error=f"{exc.code}: {exc}")

    def scan(self, workspace: Path, config: ScanConfig) -> list[RawFinding]:
        root = workspace.resolve()
        rules = (config.rules_path or Path(__file__).parent / "rules").resolve()
        if not root.is_dir():
            raise AnalyzerError("INVALID_WORKSPACE", f"Workspace is not a directory: {workspace}")
        if not rules.is_dir():
            raise AnalyzerError("INVALID_RULES", f"Semgrep rules directory does not exist: {rules}")
        result = self._run(
            [
                self.executable,
                "scan",
                "--config",
                str(rules),
                "--no-git-ignore",
                "--json",
                "--quiet",
                "--metrics=off",
                str(root),
            ],
            config.timeout_seconds,
        )
        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise AnalyzerError("INVALID_OUTPUT", "Semgrep did not return valid JSON") from exc
        errors = payload.get("errors", [])
        if errors:
            summary = "; ".join(str(e.get("message", e)) for e in errors[:3])
            raise AnalyzerError("ANALYSIS_ERROR", summary)
        if result.returncode not in (0, 1):
            raise AnalyzerError("PROCESS_ERROR", result.stderr.strip() or f"Semgrep exited {result.returncode}")
        self.last_exit_code = result.returncode
        self.last_scanned_files = {
            _relative_path(path, root) for path in payload.get("paths", {}).get("scanned", [])
        }
        version = self._cached_version or self.health_check().version
        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            extra = item.get("extra") or {}
            metadata = extra.get("metadata") or {}
            start = item.get("start") or {}
            end = item.get("end") or {}
            path = str(item.get("path") or "")
            try:
                relative = Path(path).resolve().relative_to(root).as_posix()
            except (ValueError, OSError):
                relative = path.replace("\\", "/")
            cwes = metadata.get("cwe", [])
            if isinstance(cwes, str):
                cwes = [cwes]
            owasp = metadata.get("owasp")
            if isinstance(owasp, list):
                owasp = owasp[0] if owasp else None
            findings.append(RawFinding(
                analyzer=self.name,
                rule_id=str(item.get("check_id", "unknown")),
                title=str(metadata.get("short description") or item.get("check_id", "Static analysis finding")),
                message=str(extra.get("message") or "Semgrep matched a rule."),
                severity=_severity(extra.get("severity")),
                confidence=str(metadata.get("confidence", "MEDIUM")).upper(),
                path=relative or None,
                start_line=_integer(start.get("line")),
                end_line=_integer(end.get("line")),
                cwe_ids=[str(c) if str(c).startswith("CWE-") else f"CWE-{c}" for c in cwes],
                owasp_category=str(owasp) if owasp else None,
                remediation=metadata.get("fix") or metadata.get("remediation"),
                references=_strings(metadata.get("references")),
                evidence=[{"kind": "source", "source_excerpt": extra.get("lines", "")}],
                raw_evidence={
                    "tool": self.name,
                    "tool_version": version,
                    "exit_code": result.returncode,
                    "result": item,
                },
            ))
        return findings


def _severity(value: Any) -> str:
    return {
        "CRITICAL": "CRITICAL",
        "ERROR": "HIGH",
        "HIGH": "HIGH",
        "WARNING": "MEDIUM",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "INFO": "INFO",
    }.get(str(value).upper(), "MEDIUM")


def _integer(value: Any) -> int | None:
    return value if isinstance(value, int) and value > 0 else None


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value] if isinstance(value, list) else []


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
