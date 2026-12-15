"""Integration tests for external uploaded ZIP project end-to-end scan, patch, and verification."""

from __future__ import annotations

import io
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient

from app.main import create_api_app


def _build_external_flask_zip() -> bytes:
    app_py = (
        "import sqlite3\n"
        "from flask import Flask\n\n"
        "def create_sample_app():\n"
        "    app = Flask(__name__)\n"
        "    @app.get('/health')\n"
        "    def health():\n"
        "        return {'ok': True}\n"
        "    return app\n\n"
        "def find_user(db_path: str, username: str):\n"
        "    conn = sqlite3.connect(db_path)\n"
        "    try:\n"
        "        return conn.execute(f\"SELECT id, username FROM users WHERE username = '{username}'\").fetchone()\n"
        "    finally:\n"
        "        conn.close()\n"
    )
    test_py = (
        "import sqlite3\n"
        "from pathlib import Path\n"
        "from sample_app import create_sample_app, find_user\n\n"
        "def test_health_and_valid_user(tmp_path: Path) -> None:\n"
        "    db = tmp_path / 'test.db'\n"
        "    conn = sqlite3.connect(db)\n"
        "    conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)')\n"
        "    conn.execute(\"INSERT INTO users (username) VALUES ('alice')\")\n"
        "    conn.commit()\n"
        "    conn.close()\n\n"
        "    client = create_sample_app().test_client()\n"
        "    assert client.get('/health').status_code == 200\n"
        "    row = find_user(str(db), 'alice')\n"
        "    assert row is not None and row[1] == 'alice'\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sample_app.py", app_py)
        zf.writestr("test_sample_app.py", test_py)
    return buf.getvalue()


def test_external_zip_project_assisted_fix_and_restart_safe_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "pz.db"
    api = create_api_app(artifacts_root=tmp_path, db_path=db_path)
    client = TestClient(api)

    proj_resp = client.post(
        "/api/v1/projects",
        files={"file": ("external-app.zip", _build_external_flask_zip(), "application/zip")},
        data={"name": "External Sample App"},
    )
    assert proj_resp.status_code == 201
    project = proj_resp.json()
    project_id = project["project_id"]

    scan_resp = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "mode": "ASSISTED_FIX",
            "scope": {"lab_mode": False, "patch_static_candidates": True},
            "run_async": False,
        },
    )
    assert scan_resp.status_code == 202
    job = scan_resp.json()
    job_id = job["job_id"]
    assert job["status"] == "COMPLETED"

    findings = client.get(f"/api/v1/scans/{job_id}/findings").json()
    sqli_findings = [f for f in findings if "CWE-89" in (f.get("cwe_ids") or [])]
    assert sqli_findings, f"Expected CWE-89 finding in external ZIP, got: {findings}"
    assert sqli_findings[0]["status"] == "VERIFIED"

    rep = client.get(f"/api/v1/reports/{job_id}?format=json").json()
    assert rep["metrics"]["patches_verified"] >= 1
    assert any(v["reattack_status"] == "SAST_RECHECK_PASSED" for v in rep["verifications"])
    assert any(v["test_summary"]["passed"] >= 1 for v in rep["verifications"])

    # Original uploaded snapshot must remain unpatched and untouched
    orig_code = (Path(project["original_snapshot"]) / "sample_app.py").read_text(encoding="utf-8")
    assert "f\"SELECT id, username FROM users WHERE username = '{username}'\"" in orig_code

    # Simulate server restart (brand new FastAPI/JobService instance reading same SQLite DB)
    api_restarted = create_api_app(artifacts_root=tmp_path, db_path=db_path)
    client2 = TestClient(api_restarted)
    patch_id = rep["patches"][0]["patch_id"]

    rb = client2.post(f"/api/v1/patches/{patch_id}/rollback")
    assert rb.status_code == 200
    assert rb.json()["status"] == "ROLLED_BACK"

    rej = client2.post(f"/api/v1/patches/{patch_id}/reject")
    assert rej.status_code == 200
    assert rej.json()["status"] == "REJECTED"

    regen = client2.post(f"/api/v1/patches/{patch_id}/regenerate")
    assert regen.status_code == 200
    assert regen.json()["patch_id"] != patch_id


def test_workspace_rescan_export_and_github_push(tmp_path: Path) -> None:
    import subprocess
    import pytest

    db_path = tmp_path / "pz.db"
    api = create_api_app(artifacts_root=tmp_path, db_path=db_path)
    service = api.state.job_service

    # Set up a local bare git remote to test clone -> patch -> rescan -> push cleanly offline
    bare_remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_remote)], check=True, capture_output=True)
    seed_dir = tmp_path / "seed"
    subprocess.run(["git", "clone", str(bare_remote), str(seed_dir)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "config", "user.email", "test@example.com"], check=True)
    (seed_dir / "script.js").write_text('el.innerHTML = userInput;\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_dir), "add", "script.js"], check=True)
    subprocess.run(["git", "-C", str(seed_dir), "commit", "-m", "initial vulnerable"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_dir), "push", "origin", "HEAD:main"], check=True, capture_output=True)

    snapshot = tmp_path / "projects" / "proj-gh" / "original"
    snapshot.mkdir(parents=True)
    (snapshot / "script.js").write_text('el.innerHTML = userInput;\n', encoding="utf-8")
    service.store.save_project({
        "project_id": "proj-gh",
        "name": "Local Bare GH",
        "source_type": "github",
        "source_ref_redacted": str(bare_remote),
        "original_snapshot": str(snapshot),
        "snapshot_checksum_count": 1,
        "partial_analysis": False,
        "profile_json": {},
    })

    job = service.start_scan(project_id="proj-gh", mode="REPORT_ONLY", run_async=False)
    findings = service.store.get_findings(job["job_id"])
    assert len(findings) == 1

    patch = service.propose_patch(findings[0]["finding_id"])
    assert patch["status"] == "PROPOSED"
    applied = service.apply_patch(patch["patch_id"])
    assert applied["status"] == "APPLIED"

    # Workspace file must reflect the fix while original snapshot stays untouched
    assert ".textContent" in service.read_workspace_file(job["job_id"], "script.js")
    assert ".innerHTML" in (snapshot / "script.js").read_text(encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        service.read_workspace_file(job["job_id"], "../escape.txt")

    # Re-scan patched workspace should report 0 remaining findings
    rescan_job = service.rescan_workspace(job["job_id"])
    assert service.store.get_findings(rescan_job["job_id"]) == []

    # Exported ZIP should contain the patched script.js
    exported = service.export_workspace_zip(job["job_id"])
    with zipfile.ZipFile(io.BytesIO(exported), "r") as zf:
        assert ".textContent" in zf.read("script.js").decode("utf-8")

    # 1. Push patched workspace to a feature branch (branch_pr mode)
    push_res = service.push_workspace_to_github(
        job["job_id"],
        branch="patchzero-fixes",
        commit_message="Fix DOM XSS",
        push_mode="branch_pr",
        base_branch="main",
    )
    assert push_res["pushed"] is True
    assert push_res["push_mode"] == "branch_pr"
    assert push_res["branch"] == "patchzero-fixes"
    assert push_res["commit_sha"]

    verify_clone = tmp_path / "verify_clone"
    subprocess.run(["git", "clone", "--branch", "patchzero-fixes", str(bare_remote), str(verify_clone)], check=True, capture_output=True)
    assert ".textContent" in (verify_clone / "script.js").read_text(encoding="utf-8")

    # 2. Push directly to main branch (direct mode)
    direct_res = service.push_workspace_to_github(
        job["job_id"],
        branch="main",
        commit_message="Fix DOM XSS directly on main",
        push_mode="direct",
    )
    assert direct_res["pushed"] is True
    assert direct_res["push_mode"] == "direct"
    assert direct_res["branch"] == "main"
    assert direct_res["commit_sha"]

    verify_main = tmp_path / "verify_main"
    subprocess.run(["git", "clone", "--branch", "main", str(bare_remote), str(verify_main)], check=True, capture_output=True)
    assert ".textContent" in (verify_main / "script.js").read_text(encoding="utf-8")
