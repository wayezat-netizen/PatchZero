"""Integration tests for Member 4 FastAPI /api/v1 endpoints and end-to-end flow."""

from __future__ import annotations

import io
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient

from app.main import create_api_app


def test_api_health_and_error_envelope(tmp_path: Path) -> None:
    api = create_api_app(artifacts_root=tmp_path, db_path=tmp_path / "pz.db")
    client = TestClient(api)

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ready"
    assert body["db"]["status"] == "ok"

    missing = client.get("/api/v1/projects/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "NOT_FOUND"

    # Malicious traversal ZIP rejected cleanly with 400
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../escape.py", b"bad")
    bad_upload = client.post(
        "/api/v1/projects",
        files={"file": ("evil.zip", buf.getvalue(), "application/zip")},
        data={"name": "Evil"},
    )
    assert bad_upload.status_code == 400
    assert bad_upload.json()["error"]["code"] == "PATH_TRAVERSAL"


def test_api_end_to_end_local_lab_scan_patch_verify_and_reports(tmp_path: Path) -> None:
    api = create_api_app(artifacts_root=tmp_path, db_path=tmp_path / "pz.db")
    client = TestClient(api)

    proj_resp = client.post(
        "/api/v1/projects",
        json={"name": "Lab E2E", "source_type": "local_lab"},
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["project_id"]

    scan_resp = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "mode": "ASSISTED_FIX",
            "scope": {"lab_mode": True, "target_url": "testclient"},
            "run_async": False,
            "selected_cases": ["V01"],
        },
    )
    assert scan_resp.status_code == 202
    job = scan_resp.json()
    job_id = job["job_id"]
    assert job["status"] == "COMPLETED"

    findings = client.get(f"/api/v1/scans/{job_id}/findings").json()
    assert len(findings) >= 1
    assert findings[0]["status"] == "VERIFIED"

    events = client.get(f"/api/v1/scans/{job_id}/events").json()
    assert any(e["stage"] == "RED_TEAM" for e in events)
    assert any(e["stage"] == "VERIFY" for e in events)

    json_rep = client.get(f"/api/v1/reports/{job_id}?format=json")
    assert json_rep.status_code == 200
    assert json_rep.json()["metrics"]["patches_verified"] >= 1

    html_rep = client.get(f"/api/v1/reports/{job_id}?format=html")
    assert html_rep.status_code == 200
    assert "PatchZero Security Assessment Report" in html_rep.text
