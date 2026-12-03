"""V02 (CWE-287): Admin routes missing authentication and role enforcement."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, session

from app.target_lab.database import get_connection

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/admin")
def admin_panel():
    """Admin dashboard. VULNERABLE (V02 / CWE-287): no auth or admin role check."""
    conn = get_connection(current_app.config["DB_PATH"])
    try:
        users = conn.execute(
            "SELECT id, username, email, role FROM users ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    return render_template(
        "admin.html",
        users=users,
        current_user=session.get("username", "anonymous"),
    )


@admin_bp.route("/admin/users")
def admin_users_api():
    """JSON admin user listing. VULNERABLE (V02 / CWE-287): no auth or admin check."""
    conn = get_connection(current_app.config["DB_PATH"])
    try:
        rows = conn.execute(
            "SELECT id, username, email, role FROM users ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    return jsonify({"users": [dict(row) for row in rows]})
