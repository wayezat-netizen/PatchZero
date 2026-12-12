"""Integration test for Website URL DAST workflow through FastAPI /api/v1."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_api_app


def test_website_url_dast_scan_end_to_end(tmp_path: Path) -> None:
    api = create_api_app(artifacts_root=tmp_path, db_path=tmp_path / "pz.db")
    client = TestClient(api)

    proj_resp = client.post(
        "/api/v1/projects",
        json={
            "name": "Local Lab URL DAST",
            "source_type": "website_url",
            "target_url": "http://127.0.0.1:5001",
            "authorized": True,
            "lab_mode": True,
        },
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["project_id"]

    scan_resp = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "mode": "REPORT_ONLY",
            "scope": {
                "target_url": "testclient",
                "authorized": True,
                "lab_mode": True,
                "active_mode": True,
            },
            "run_async": False,
        },
    )
    assert scan_resp.status_code == 202
    job = scan_resp.json()
    job_id = job["job_id"]
    assert job["status"] == "REPORT_READY"
    assert job["analyzer_runs_json"][0]["analyzer"] == "web_dast"

    findings = client.get(f"/api/v1/scans/{job_id}/findings").json()
    rules = {f["analyzer_rule_id"] for f in findings}
    assert "web_dast.missing-security-headers" in rules
    assert "web_dast.reflected-xss" in rules
    assert all(f["location"]["url"] for f in findings)

    rep = client.get(f"/api/v1/reports/{job_id}?format=html")
    assert rep.status_code == 200
    assert "PatchZero Security Assessment Report" in rep.text
