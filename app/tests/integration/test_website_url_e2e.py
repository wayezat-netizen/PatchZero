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

    # Generating a patch for a black-box Website URL finding must produce an advisory diff
    # without creating a dummy source workspace or allowing auto-apply.
    xss_finding = next(f for f in findings if f["analyzer_rule_id"] == "web_dast.reflected-xss")
    patch_resp = client.post(f"/api/v1/findings/{xss_finding['finding_id']}/patch-proposals")
    assert patch_resp.status_code == 200
    patch = patch_resp.json()
    assert patch["advisory_only"] is True
    assert patch["status"] == "NEEDS_HUMAN"
    assert "--- a/" not in patch["unified_diff"]
    assert "+++ b/" not in patch["unified_diff"]
    assert "+" in patch["unified_diff"]
    assert "HTML-escape" in patch["unified_diff"]
    assert patch["changed_files"] == []

    updated_job = client.get(f"/api/v1/scans/{job_id}").json()
    assert not updated_job.get("workspace_root")

    apply_resp = client.post(f"/api/v1/patches/{patch['patch_id']}/apply")
    assert apply_resp.status_code == 409

    regen_resp = client.post(f"/api/v1/patches/{patch['patch_id']}/regenerate")
    assert regen_resp.status_code == 200
    assert regen_resp.json()["attempt_no"] == 2
    assert regen_resp.json()["advisory_only"] is True

    rep_after = client.get(f"/api/v1/reports/{job_id}?format=html")
    assert rep_after.status_code == 200
    assert "HTML-escape" in rep_after.text
