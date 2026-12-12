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
