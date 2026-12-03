"""V07 (CWE-352): Profile update route missing CSRF token validation."""

from __future__ import annotations

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.target_lab.database import get_connection

profile_bp = Blueprint("profile", __name__)


@profile_bp.route("/profile", methods=["GET"])
def profile_page():
    """Render the logged-in user's profile editor."""
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        user = conn.execute(
            "SELECT id, username, email, role, bio FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()
    if user is None:
        return redirect(url_for("auth.login"))
    return render_template("profile.html", user=user)


@profile_bp.route("/profile/update", methods=["POST"])
def update_profile():
    """Update email and bio. VULNERABLE (V07 / CWE-352): no CSRF protection."""
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    email = (request.form.get("email") or "").strip()
    bio = (request.form.get("bio") or "").strip()
    if not email:
        return "Email is required.", 400

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        conn.execute(
            "UPDATE users SET email = ?, bio = ? WHERE id = ?",
            (email, bio, user_id),
        )
        conn.commit()
    finally:
        conn.close()

    flash("Profile updated.")
    return redirect(url_for("profile.profile_page"))
