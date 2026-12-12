from pathlib import Path

from app.analyzers.orchestrator import AnalyzerRun, build_coverage
from app.core.profiler.project_profiler import profile_project


def test_profiler_detects_languages_manifests_frameworks_and_hints(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    (tmp_path / "requirements-lab.txt").write_text("Flask==2.0.1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text('{"dependencies": {"react": "18.0.0"}}\n', encoding="utf-8")
    (tmp_path / "frontend" / "client.tsx").write_text("export const App = () => null;\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "noise.js").write_text("bad", encoding="utf-8")

    result = profile_project(tmp_path)

    assert result.languages == {"python": 2, "typescript": 1}
    assert result.manifests == ["Node.js", "Python"]
    assert result.frameworks == ["Flask", "React"]
    assert any(h.startswith("pytest -q") for h in result.test_command_hints)
    assert any(h.startswith("npm test") for h in result.test_command_hints)
    assert "javascript" not in result.languages


def test_profiler_caps_file_walk(tmp_path: Path) -> None:
    for index in range(4):
        (tmp_path / f"{index}.py").touch()
    result = profile_project(tmp_path, max_files=2)
    assert result.file_count == 2
    assert result.truncated is True


def test_coverage_reports_analyzed_file_count_and_fraction(tmp_path: Path) -> None:
    for name in ("one.py", "two.py", "page.ts"):
        (tmp_path / name).touch()
    profile = profile_project(tmp_path)

    class FakeSemgrep:
        name = "semgrep"
        supported_languages = {"python"}
        last_scanned_files = {"one.py"}

    report = build_coverage(profile, [FakeSemgrep()], [AnalyzerRun("semgrep", "COMPLETED", "test", 1)])
    assert report["languages"]["python"]["eligible_files"] == 2
    assert report["languages"]["python"]["files_analyzed"] == 1
    assert report["languages"]["python"]["coverage_ratio"] == 0.5
    assert report["languages"]["typescript"]["status"] == "NOT_ANALYZED"
