"""Baseline normal-feature regression tests for the PatchZero Flask/SQLite lab.

All tests in this suite verify expected functional behavior of the portal and
must continue to pass both before and after Blue-Team security patches.
"""

from __future__ import annotations

import io
import re


def test_home_page_renders(client) -> None:
    """Home page loads with portal heading."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"PatchZero Target Lab Portal" in resp.data


def test_registration_and_login_flow(client) -> None:
    """A new user can register, log in with valid credentials, view dashboard, and log out."""
    reg_resp = client.post(
        "/register",
        data={
            "username": "charlie",
            "email": "charlie@patchzero.lab",
            "password": "charlie_secure_pass",
        },
        follow_redirects=False,
    )
    assert reg_resp.status_code == 302
    assert "/login" in reg_resp.headers["Location"]

    # Duplicate username must be rejected cleanly
    dup_resp = client.post(
        "/register",
        data={
            "username": "charlie",
            "email": "other@patchzero.lab",
            "password": "pass",
        },
    )
    assert dup_resp.status_code == 409

    # Valid login succeeds
    login_resp = client.post(
        "/login",
        data={"username": "charlie", "password": "charlie_secure_pass"},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert b"Dashboard" in login_resp.data
    assert b"charlie" in login_resp.data

    # Logout clears session and redirects away from dashboard
    logout_resp = client.get("/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    dash_after_logout = client.get("/dashboard", follow_redirects=False)
    assert dash_after_logout.status_code == 302
    assert "/login" in dash_after_logout.headers["Location"]


def test_invalid_password_rejected(client) -> None:
    """Valid username with wrong password must return 401."""
    resp = client.post(
        "/login",
        data={"username": "alice", "password": "definitely-wrong-password"},
    )
    assert resp.status_code == 401
    assert b"Invalid username or password" in resp.data


def test_dashboard_and_own_note_accessible(alice_client) -> None:
    """Authenticated user can view dashboard and read their own seeded note."""
    dash = alice_client.get("/dashboard")
    assert dash.status_code == 200
    assert b"Alice Sprint Note" in dash.data

    own_note = alice_client.get("/notes/1")
    assert own_note.status_code == 200
    assert b"Review static analysis baseline" in own_note.data


def test_catalog_search_normal_query(client) -> None:
    """Searching for a known keyword returns matching seeded catalog items."""
    resp = client.get("/search?q=SQLite")
    assert resp.status_code == 200
    assert b"SQLite Parameterization Guide" in resp.data


def test_comments_submission_and_listing(alice_client) -> None:
    """Authenticated user can post a normal feedback comment and see it listed."""
    post_resp = alice_client.post(
        "/comments",
        data={"body": "Normal regression test feedback message."},
        follow_redirects=True,
    )
    assert post_resp.status_code == 200
    assert b"Normal regression test feedback message." in post_resp.data


def test_allowed_file_download(client) -> None:
    """Downloading seeded sample files returns 200 with expected content."""
    resp = client.get("/download?file=welcome.txt")
    assert resp.status_code == 200
    assert b"Welcome to PatchZero Target Lab" in resp.data


def test_allowed_text_file_upload(alice_client) -> None:
    """Authenticated user can upload an allowed .txt file."""
    resp = alice_client.post(
        "/upload",
        data={"file": (io.BytesIO(b"hello regression"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 201
    payload = resp.get_json()
    assert payload["status"] == "uploaded"
    assert payload["filename"] == "notes.txt"


def test_profile_update_normal_flow(alice_client) -> None:
    """Authenticated user can load /profile and update email/bio."""
    page = alice_client.get("/profile")
    assert page.status_code == 200
    html = page.get_data(as_text=True)

    form_data = {
        "email": "alice.updated@patchzero.lab",
        "bio": "Updated developer bio",
    }
    # Preserve compatibility if a CSRF token input is added by a later patch
    csrf_match = re.search(
        r'name=["\'](_?csrf_token)["\'][^>]*value=["\']([^"\']+)["\']',
        html,
    )
    if csrf_match:
        form_data[csrf_match.group(1)] = csrf_match.group(2)

    resp = alice_client.post("/profile/update", data=form_data, follow_redirects=True)
    assert resp.status_code == 200
    assert b"alice.updated@patchzero.lab" in resp.data


def test_safe_relative_redirect(client) -> None:
    """Relative local redirect target works normally."""
    resp = client.get("/go?next=/search", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/search")


def test_item_lookup_valid_id(client) -> None:
    """Valid item ID lookup returns JSON record."""
    resp = client.get("/item-lookup?id=1")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["found"] is True
    assert data["item"]["title"] == "Flask Security Checklist"


def test_checksum_valid_sample_file(client) -> None:
    """Checksum endpoint returns a valid SHA-256 digest for welcome.txt."""
    resp = client.get("/tools/checksum?filename=welcome.txt")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data["sha256"]) == 64


def test_admin_route_works_for_authenticated_admin(admin_client) -> None:
    """Authenticated admin user can access /admin and /admin/users."""
    panel = admin_client.get("/admin")
    assert panel.status_code == 200
    assert b"Admin Panel" in panel.data

    users_api = admin_client.get("/admin/users")
    assert users_api.status_code == 200
    usernames = {u["username"] for u in users_api.get_json()["users"]}
    assert {"admin", "alice", "bob"}.issubset(usernames)
