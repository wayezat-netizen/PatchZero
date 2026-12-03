"""Bounded, non-destructive lab-only proof tests for benchmark cases V01-V18.

These tests assert the reproducible presence of each isolated vulnerability
in the unpatched target lab baseline. When a case is patched in a disposable
workspace, its corresponding proof test is expected to fail (confirming fix).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
from pathlib import Path

from app.target_lab.vulnerable_routes.password_utils import hash_password
from app.target_lab.vulnerable_routes.token_service import LAB_TOKEN_SIGNING_SECRET


def test_v01_sql_injection_login(client) -> None:
    """V01 (CWE-89): SQL comment payload bypasses password check on /login."""
    resp = client.post(
        "/login",
        data={"username": "admin' -- ", "password": "wrong-password"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert "/dashboard" in resp.headers["Location"]
    dash = client.get("/dashboard")
    assert b"Dashboard" in dash.data
    assert b"admin" in dash.data


def test_v02_broken_auth_admin_route(client) -> None:
    """V02 (CWE-287): Unauthenticated request accesses admin user listing."""
    resp = client.get("/admin/users")
    assert resp.status_code == 200
    users = resp.get_json()["users"]
    assert any(u["username"] == "admin" for u in users)


def test_v03_reflected_xss_search(client) -> None:
    """V03 (CWE-79): Unescaped script tag reflected in /search HTML response."""
    payload = "<script>alert('v03')</script>"
    resp = client.get("/search", query_string={"q": payload})
    assert resp.status_code == 200
    assert payload in resp.get_data(as_text=True)


def test_v04_stored_xss_comments(alice_client, client) -> None:
    """V04 (CWE-79): Stored SVG payload rendered unescaped on /comments."""
    payload = "<svg onload=alert('v04')>"
    post_resp = alice_client.post("/comments", data={"body": payload}, follow_redirects=False)
    assert post_resp.status_code == 302

    list_resp = client.get("/comments")
    assert list_resp.status_code == 200
    assert payload in list_resp.get_data(as_text=True)


def test_v05_hardcoded_secret(client) -> None:
    """V05 (CWE-798): Token forged using hardcoded literal validates successfully."""
    subject = "alice"
    forged_sig = hmac.new(
        LAB_TOKEN_SIGNING_SECRET.encode("utf-8"),
        subject.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    resp = client.post(
        "/api/token-verify",
        json={"subject": subject, "signature": forged_sig},
    )
    assert resp.status_code == 200
    assert resp.get_json()["valid"] is True


def test_v06_path_traversal_download(client) -> None:
    """V06 (CWE-22): ../ traversal reads lab sentinel file outside sample_files."""
    resp = client.get("/download", query_string={"file": "../secret_lab_note.txt"})
    assert resp.status_code == 200
    assert "PATCHZERO_LAB_TRAVERSAL_MARKER_ONLY" in resp.get_data(as_text=True)


def test_v07_missing_csrf_profile_update(alice_client) -> None:
    """V07 (CWE-352): State-changing POST /profile/update succeeds without CSRF token."""
    resp = alice_client.post(
        "/profile/update",
        data={"email": "csrf-changed@patchzero.lab", "bio": "no token needed"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"csrf-changed@patchzero.lab" in resp.data


def test_v08_idor_user_notes(alice_client) -> None:
    """V08 (CWE-639): User alice can read bob's private note id=2."""
    resp = alice_client.get("/notes/2")
    assert resp.status_code == 200
    assert "PRIVATE_BOB_NOTE_CONTENT_IDOR_LAB_SENTINEL" in resp.get_data(as_text=True)


def test_v09_weak_session_cookie_flags(client) -> None:
    """V09 (CWE-614/CWE-1004): Login session cookie lacks HttpOnly and SameSite."""
    resp = client.post(
        "/login",
        data={"username": "alice", "password": "alice123"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    set_cookie = resp.headers.get("Set-Cookie", "")
    assert "session=" in set_cookie
    assert "HttpOnly" not in set_cookie
    assert "SameSite" not in set_cookie


def test_v10_verbose_error_traceback(client) -> None:
    """V10 (CWE-209): Invalid lookup exposes raw Python traceback in HTTP 500."""
    resp = client.get("/item-lookup?id=not_an_int")
    assert resp.status_code == 500
    data = resp.get_json()
    assert "Traceback (most recent call last)" in data["traceback"]


def test_v11_unsafe_file_upload(alice_client, lab_paths) -> None:
    """V11 (CWE-434): Arbitrary .py extension is accepted by /upload."""
    resp = alice_client.post(
        "/upload",
        data={"file": (io.BytesIO(b"print('lab')\n"), "unrestricted.py")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 201
    assert (lab_paths.uploads_dir / "unrestricted.py").is_file()


def test_v12_command_injection_checksum(client) -> None:
    """V12 (CWE-78): Shell metacharacters execute bounded echo marker via shell=True."""
    resp = client.get(
        "/tools/checksum",
        query_string={"filename": "welcome.txt && echo PATCHZERO_CMD_MARKER"},
    )
    assert resp.status_code == 200
    assert "PATCHZERO_CMD_MARKER" in resp.get_json()["diag_output"]


def test_v13_open_redirect(client) -> None:
    """V13 (CWE-601): /go redirects directly to untrusted external domain."""
    resp = client.get("/go", query_string={"next": "https://evil.example/phish"}, follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["Location"] == "https://evil.example/phish"


def test_v14_insecure_cors_reflection(client) -> None:
    """V14 (CWE-942): Untrusted Origin reflected with Allow-Credentials=true."""
    untrusted_origin = "https://untrusted.example"
    resp = client.get("/api/public-summary", headers={"Origin": untrusted_origin})
    assert resp.status_code == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == untrusted_origin
    assert resp.headers.get("Access-Control-Allow-Credentials") == "true"


def test_v15_missing_security_headers(client) -> None:
    """V15 (CWE-693): Responses omit X-Content-Type-Options and X-Frame-Options."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "X-Content-Type-Options" not in resp.headers
    assert "X-Frame-Options" not in resp.headers


def test_v16_weak_password_storage() -> None:
    """V16 (CWE-916): hash_password produces deterministic unsalted MD5 digest."""
    expected_md5 = hashlib.md5(b"alice123").hexdigest()
    assert hash_password("alice123") == expected_md5


def test_v17_sensitive_data_in_logs(client, lab_paths, caplog) -> None:
    """V17 (CWE-532): Plaintext password is written to audit log file and logger."""
    caplog.set_level(logging.INFO, logger="patchzero.target_lab.audit")
    secret_input = "LabTestSecret99!"
    resp = client.post(
        "/api/auth-audit",
        json={"username": "alice", "password": secret_input},
    )
    assert resp.status_code == 201
    log_text = lab_paths.audit_log_path.read_text(encoding="utf-8")
    assert secret_input in log_text
    assert any(secret_input in rec.message for rec in caplog.records)


def test_v18_vulnerable_dependency_manifest() -> None:
    """V18 (CWE-1104): Controlled requirements-lab.txt contains known outdated pins."""
    manifest_path = Path(__file__).resolve().parents[2] / "target_lab" / "requirements-lab.txt"
    content = manifest_path.read_text(encoding="utf-8")
    assert "Flask==2.0.1" in content
    assert "urllib3==1.26.4" in content
