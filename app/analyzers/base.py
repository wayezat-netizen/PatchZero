"""Stable contracts shared by static-analysis adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Protocol


class AnalyzerError(RuntimeError):
    """Structured analyzer invocation or output error."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def resolve_executable(executable: str) -> str:
    """Resolve an executable name from PATH or the active Python environment."""
    candidate = Path(executable)
    if candidate.is_file():
        return str(candidate)
    found = shutil.which(executable)
    if found:
        return found
    env_dir = Path(sys.executable).resolve().parent
    for suffix in ("", ".exe"):
        env_candidate = env_dir / f"{executable}{suffix}"
        if env_candidate.is_file():
            return str(env_candidate)
    return executable


class ToolRunner:
    """Bounded subprocess runner with clear tool-specific error reporting."""

    def __init__(self, executable: str, tool_label: str) -> None:
        self.executable = executable
        self.tool_label = tool_label

    def _run(self, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        command = [resolve_executable(args[0]), *args[1:]] if args else args
        try:
            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise AnalyzerError(
                "TOOL_UNAVAILABLE",
                f"{self.tool_label} executable not found: {self.executable}",
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise AnalyzerError(
                "TIMEOUT",
                f"{self.tool_label} exceeded {timeout} seconds",
            ) from exc


@dataclass(frozen=True)
class ScanConfig:
    """Bounded analyzer configuration; commands never come from project content."""

    timeout_seconds: int = 60
    rules_path: Path | None = None


@dataclass(frozen=True)
class ToolHealth:
    name: str
    available: bool
    version: str | None = None
    error: str | None = None


@dataclass
class RawFinding:
    """Tool-neutral finding with original analyzer payload retained."""

    analyzer: str
    rule_id: str
    title: str
    message: str
    severity: str
    confidence: str
    path: str | None
    start_line: int | None
    end_line: int | None
    cwe_ids: list[str] = field(default_factory=list)
    owasp_category: str | None = None
    language: str | None = None
    framework: str | None = None
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    raw_evidence: dict[str, Any] = field(default_factory=dict)


class AnalyzerAdapter(Protocol):
    name: str
    supported_languages: set[str]

    def is_available(self) -> bool: ...
    def scan(self, workspace: Path, config: ScanConfig) -> list[RawFinding]: ...
    def health_check(self) -> ToolHealth: ...
