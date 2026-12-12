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
