"""Unit tests for Member 4 safe intake validation and XSS-safe reporting."""

from __future__ import annotations

import io
from pathlib import Path
import stat
import zipfile

import pytest

from app.core.intake.intake_manager import (
    IntakeError,
    create_project_from_files,
    create_project_from_github,
    create_project_from_url,
    create_project_from_zip,
)
from app.core.reporting.report_service import build_html_report, build_json_report, compute_metrics
from app.core.storage import PatchZeroStore, resolve_storage_paths
from app.target_lab.config import LabConfig, REPO_ROOT


def _make_zip_bytes(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, ext_attr in entries:
            info = zipfile.ZipInfo(name)
            if ext_attr is not None:
                info.external_attr = ext_attr
            zf.writestr(info, data)
    return buf.getvalue()


def test_zip_intake_rejects_traversal_absolute_and_symlinks(tmp_path: Path) -> None:
    traversal_zip = _make_zip_bytes([("../evil.py", b"print(1)", None)])
    with pytest.raises(IntakeError) as exc1:
        create_project_from_zip(name="t", zip_bytes=traversal_zip, artifacts_root=tmp_path)
    assert exc1.value.code == "PATH_TRAVERSAL"

    abs_zip = _make_zip_bytes([("/etc/passwd", b"root:x", None)])
    with pytest.raises(IntakeError) as exc2:
        create_project_from_zip(name="t", zip_bytes=abs_zip, artifacts_root=tmp_path)
    assert exc2.value.code == "PATH_TRAVERSAL"

    symlink_attr = (stat.S_IFLNK | 0o777) << 16
    sym_zip = _make_zip_bytes([("link.py", b"/etc/passwd", symlink_attr)])
    with pytest.raises(IntakeError) as exc3:
        create_project_from_zip(name="t", zip_bytes=sym_zip, artifacts_root=tmp_path)
    assert exc3.value.code == "UNSAFE_ARCHIVE"


def test_zip_intake_extracts_valid_project_and_profiles(tmp_path: Path) -> None:
    valid_zip = _make_zip_bytes([("app.py", b"from flask import Flask\napp = Flask(__name__)\n", None)])
    rec = create_project_from_zip(name="valid-app", zip_bytes=valid_zip, artifacts_root=tmp_path)
    assert rec.source_type == "zip"
    assert rec.snapshot_checksum_count == 1
    assert "python" in rec.profile_json["languages"]


def test_files_github_and_url_intake_safety(tmp_path: Path) -> None:
    rec = create_project_from_files(name="partial", files=[("demo.py", b"x = 1\n")], artifacts_root=tmp_path)
    assert rec.partial_analysis is True

    with pytest.raises(IntakeError):
        create_project_from_github(name="bad", repo_url="https://user:token@github.com/a/b", artifacts_root=tmp_path)

    with pytest.raises(IntakeError) as auth_exc:
        create_project_from_url(name="u", target_url="https://example.com", authorized=False, artifacts_root=tmp_path)
    assert auth_exc.value.status_code == 403

    with pytest.raises(IntakeError) as meta_exc:
        create_project_from_url(
            name="m",
            target_url="http://169.254.169.254/latest/meta-data",
            authorized=True,
            lab_mode=False,
            artifacts_root=tmp_path,
        )
    assert meta_exc.value.code == "SCOPE_BLOCKED"


def test_reporting_metrics_and_html_escaping() -> None:
    findings = [
        {
            "finding_id": "f1",
            "severity": "HIGH",
            "status": "VERIFIED",
            "title": "<script>alert(1)</script>",
            "cwe_ids": ["CWE-79"],
            "location": {"path": "search.html", "start_line": 10},
        }
    ]
    patches = [{"patch_id": "p1", "status": "VERIFIED", "rationale": "escape", "unified_diff": "--- a\n+++ b"}]
    vers = [{"patch_id": "p1", "reattack_status": "EXPLOIT_BLOCKED", "build_status": "PASSED", "test_summary": {"passed": 13, "failed": 0}, "final_status": "VERIFIED"}]

    metrics = compute_metrics(findings=findings, patches=patches, verifications=vers)
    assert metrics["verified_patch_rate"] == 1.0

    report = build_json_report(
        project={"project_id": "p", "name": "Demo", "source_type": "zip", "source_ref_redacted": "a.zip"},
        job={"job_id": "j", "mode": "ASSISTED_FIX", "status": "COMPLETED", "started_at": "2026-12-04T00:00:00Z"},
        findings=findings,
        patches=patches,
        verifications=vers,
        events=[],
    )
    html_out = build_html_report(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_storage_health_and_relative_db_path_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATCHZERO_ARTIFACTS_DIR", "artifacts_custom")
    monkeypatch.setenv("PATCHZERO_DB_PATH", "artifacts_custom/pz.db")
    art_root, db_path = resolve_storage_paths(tmp_path)
    assert art_root == (tmp_path / "artifacts_custom").resolve()
    assert db_path == (tmp_path / "artifacts_custom" / "pz.db").resolve()

    store = PatchZeroStore(db_path)
    health = store.check_health()
    assert health["status"] == "ok"
    assert health["connected"] is True
    assert health["missing_tables"] == []
    assert health["counts"]["projects"] == 0

    monkeypatch.setenv("PATCHZERO_LAB_DB_PATH", "app/target_lab/lab.db")
    cfg = LabConfig.from_env()
    assert cfg.db_path == (REPO_ROOT / "app" / "target_lab" / "lab.db").resolve()
