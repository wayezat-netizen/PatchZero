"""Read-only inventory of project languages, manifests and safe test hints."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re


EXTENSION_LANGUAGES = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".html": "html", ".htm": "html", ".css": "css", ".scss": "css",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php",
    ".scala": "scala", ".kt": "kotlin", ".rs": "rust", ".cs": "csharp",
    ".swift": "swift",
}
MANIFESTS = {
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "requirements-*.txt": "Python",
    "Pipfile": "Python",
    "package.json": "Node.js",
    "Cargo.toml": "Rust",
    "go.mod": "Go",
    "pom.xml": "Java/Maven",
    "build.gradle": "Java/Gradle",
    "Gemfile": "Ruby",
    "composer.json": "PHP",
    "*.csproj": ".NET",
}
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build"}
MAX_FILES = 20000


@dataclass
class ProjectProfile:
    root: str
    file_count: int
    source_file_count: int
    languages: dict[str, int]
    files_by_language: dict[str, list[str]]
    frameworks: list[str]
    manifests: list[str]
    test_command_hints: list[str]
    excluded_file_count: int
    truncated: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _matches_manifest(filename: str, pattern: str) -> bool:
    if pattern.startswith("*"):
        return filename.endswith(pattern[1:])
    if "*" in pattern:
        prefix, suffix = pattern.split("*", 1)
        return filename.startswith(prefix) and filename.endswith(suffix)
    return filename == pattern


def profile_project(workspace: Path, max_files: int = MAX_FILES) -> ProjectProfile:
    """Inspect names and bounded text snippets only; never import or run project code."""
    root = workspace.resolve()
    if not root.is_dir():
        raise ValueError(f"Project workspace is not a directory: {workspace}")
    files: list[Path] = []
    truncated = False
    for directory, subdirectories, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(directory)
        subdirectories[:] = [
            name for name in subdirectories
            if name not in IGNORE_DIRS and not (current / name).is_symlink()
        ]
        for name in filenames:
            path = current / name
            if path.is_symlink():
                continue
            if len(files) >= max_files:
                truncated = True
                break
            if path.is_file():
                files.append(path)
        if truncated:
            break
    counts = Counter(
        EXTENSION_LANGUAGES[p.suffix.lower()]
        for p in files
        if p.suffix.lower() in EXTENSION_LANGUAGES
    )
    files_by_language: dict[str, list[str]] = {}
    for path in files:
        language = EXTENSION_LANGUAGES.get(path.suffix.lower())
        if language:
            files_by_language.setdefault(language, []).append(path.relative_to(root).as_posix())
    manifests = sorted({
        label
        for p in files
        for pattern, label in MANIFESTS.items()
        if _matches_manifest(p.name, pattern)
    })
    frameworks = _framework_hints(files)
    hints = _test_hints(files)
    return ProjectProfile(
        root=str(root),
        file_count=len(files),
        source_file_count=sum(counts.values()),
        languages=dict(sorted(counts.items())),
        files_by_language={key: sorted(value) for key, value in sorted(files_by_language.items())},
        frameworks=frameworks,
        manifests=manifests,
        test_command_hints=hints,
        excluded_file_count=len(files) - sum(counts.values()),
        truncated=truncated,
    )


def _framework_hints(files: list[Path]) -> list[str]:
    names = {p.name.lower() for p in files}
    hints: set[str] = set()
    if "flask" in " ".join(names) or _contains(files, ("from flask import", "import flask")):
        hints.add("Flask")
    if "manage.py" in names or _contains(files, ("from django", "import django")):
        hints.add("Django")
    for pkg_path in (p for p in files if p.name.lower() == "package.json"):
        text = _read(pkg_path) or ""
        for dep, label in (("express", "Express"), ("react", "React"), ("next", "Next.js")):
            if re.search(rf"['\"]{dep}['\"]\s*:", text):
                hints.add(label)
    return sorted(hints)


def _contains(files: list[Path], needles: tuple[str, ...]) -> bool:
    checked = 0
    for path in files:
        if path.suffix.lower() not in {".py", ".js", ".ts", ".tsx", ".jsx", ".json"}:
            continue
        text = _read(path)
        if text and any(n in text.lower() for n in needles):
            return True
        checked += 1
        if checked >= 500:
            break
    return False


def _test_hints(files: list[Path]) -> list[str]:
    names = {p.name.lower() for p in files}
    hints: list[str] = []
    if "pytest.ini" in names or "pyproject.toml" in names or any(p.name.startswith("test_") for p in files):
        hints.append("pytest -q (detected Python test configuration/files; review before running)")
    if "package.json" in names:
        hints.append("npm test (package.json detected; review scripts before running)")
    if "go.mod" in names:
        hints.append("go test ./... (go.mod detected; review before running)")
    if "pom.xml" in names:
        hints.append("mvn test (pom.xml detected; review before running)")
    if "cargo.toml" in names:
        hints.append("cargo test (Cargo.toml detected; review before running)")
    return hints


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > 256_000:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
