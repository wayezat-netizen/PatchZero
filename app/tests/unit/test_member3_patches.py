"""Unit tests for Member 3 diff validation, disposable patch workspace, and rollback."""

from __future__ import annotations

from pathlib import Path

from app.core.patches.diff_validator import apply_unified_diff, validate_unified_diff
from app.core.patches.workspace import PatchWorkspace


def test_diff_validator_rejects_traversal_absolute_protected_and_secrets() -> None:
    traversal = "--- a/../secret.py\n+++ b/../secret.py\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    assert not validate_unified_diff(traversal).valid

    absolute = "--- /etc/passwd\n+++ /etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    assert not validate_unified_diff(absolute).valid

    protected = "--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    assert not validate_unified_diff(protected).valid

    secret_diff = (
        "--- a/app/foo.py\n+++ b/app/foo.py\n@@ -1,1 +1,1 @@\n"
        "-x = 1\n+API_KEY = 'hardcoded-secret-literal'\n"
    )
    res = validate_unified_diff(secret_diff, allowed_files={"app/foo.py"})
    assert not res.valid
    assert "secret" in (res.reason or "").lower()

    out_of_scope = "--- a/app/other.py\n+++ b/app/other.py\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    assert not validate_unified_diff(out_of_scope, allowed_files={"app/foo.py"}).valid


def test_patch_workspace_preserves_original_and_rolls_back(tmp_path: Path) -> None:
    src = tmp_path / "repo"
    src.mkdir()
    target = src / "demo.py"
    target.write_text("x = 1\ny = 2\n", encoding="utf-8")

    ws = PatchWorkspace.create(src, workspace_parent=tmp_path / "work")
    try:
        diff = "--- a/demo.py\n+++ b/demo.py\n@@ -1,2 +1,2 @@\n-x = 1\n+x = 42\n y = 2\n"
        changed = ws.apply_diff(diff, allowed_files={"demo.py"})
        assert changed == ["demo.py"]
        assert (ws.workspace_root / "demo.py").read_text(encoding="utf-8") == "x = 42\ny = 2\n"
        # Original must remain completely untouched
        assert ws.verify_original_untouched()
        assert target.read_text(encoding="utf-8") == "x = 1\ny = 2\n"

        # Rollback restores baseline
        ws.rollback("baseline")
        assert (ws.workspace_root / "demo.py").read_text(encoding="utf-8") == "x = 1\ny = 2\n"
    finally:
        ws.cleanup()


def test_apply_unified_diff_fails_on_context_mismatch(tmp_path: Path) -> None:
    (tmp_path / "demo.py").write_text("alpha = 1\n", encoding="utf-8")
    bad_diff = "--- a/demo.py\n+++ b/demo.py\n@@ -1,1 +1,1 @@\n-wrong = 999\n+alpha = 2\n"
    try:
        apply_unified_diff(tmp_path, bad_diff, allowed_files={"demo.py"})
        assert False, "Expected DiffApplicationError"
    except Exception as exc:
        assert "mismatch" in str(exc).lower()


def test_apply_unified_diff_supports_bare_hunk_headers_and_line_offset(tmp_path: Path) -> None:
    target = tmp_path / "vulnerable_test_page.html"
    target.write_text(
        "<html>\n<body>\n    <p>Showing results for: {{ query | safe }}</p>\n</body>\n</html>\n",
        encoding="utf-8",
    )
    bare_diff = (
        "--- a/vulnerable_test_page.html\n"
        "+++ b/vulnerable_test_page.html\n"
        "@@\n"
        "-    <p>Showing results for: {{ query | safe }}</p>\n"
        "+    <p>Showing results for: {{ query }}</p>\n"
    )
    res = validate_unified_diff(bare_diff, allowed_files={"vulnerable_test_page.html"})
    assert res.valid, res.reason
    changed = apply_unified_diff(tmp_path, bare_diff, allowed_files={"vulnerable_test_page.html"})
    assert changed == ["vulnerable_test_page.html"]
    assert "{{ query }}" in target.read_text(encoding="utf-8")
    assert "| safe" not in target.read_text(encoding="utf-8")


def test_apply_unified_diff_ignores_end_markers_and_matches_redacted_secrets(tmp_path: Path) -> None:
    target = tmp_path / "script.js"
    target.write_text(
        'const PORTFOLIO_API_KEY = "pk_live_9f8a7b6c5d4e3f2a1b0c";\nconsole.log("ready");\n',
        encoding="utf-8",
    )
    llm_diff = (
        "--- a/script.js\n"
        "+++ b/script.js\n"
        "@@\n"
        '-const PORTFOLIO_API_KEY = "[REDACTED]";\n'
        '+const PORTFOLIO_API_KEY = process.env.PORTFOLIO_API_KEY || "";\n'
        ' console.log("ready");\n'
        "*** End of diff\n"
    )
    res = validate_unified_diff(llm_diff, allowed_files={"script.js"})
    assert res.valid, res.reason
    changed = apply_unified_diff(tmp_path, llm_diff, allowed_files={"script.js"})
    assert changed == ["script.js"]
    updated = target.read_text(encoding="utf-8")
    assert "pk_live_9f8a7b6c5d4e3f2a1b0c" not in updated
    assert "process.env.PORTFOLIO_API_KEY" in updated


def test_apply_unified_diff_handles_indentation_shift_and_wrong_line_number(tmp_path: Path) -> None:
    target = tmp_path / "index.html"
    prefix = "".join(f"<!-- line {i} -->\n" for i in range(1, 300))
    target.write_text(
        prefix
        + '        <template id="bio-template">\n'
        + '            <p>{{ bio_note | safe }}</p>\n'
        + '        </template>\n',
        encoding="utf-8",
    )
    shifted_diff = (
        "--- a/index.html\n"
        "+++ b/index.html\n"
        "@@ -215,3 +215,3 @@\n"
        '    <template id="bio-template">\n'
        '-        <p>{{ bio_note | safe }}</p>\n'
        '+        <p>{{ bio_note }}</p>\n'
        '    </template>\n'
    )
    changed = apply_unified_diff(tmp_path, shifted_diff, allowed_files={"index.html"})
    assert changed == ["index.html"]
    updated = target.read_text(encoding="utf-8")
    assert '            <p>{{ bio_note }}</p>' in updated
    assert "| safe" not in updated
