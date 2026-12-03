"""Normal portal routes: home landing page and authenticated user dashboard."""

from __future__ import annotations

from flask import Blueprint, current_app, redirect, render_template, session, url_for

from app.target_lab.database import get_connection

portal_bp = Blueprint("portal", __name__)


@portal_bp.route("/")
def index():
    """Render the target lab home page."""
    return render_template("index.html", username=session.get("username"))


@portal_bp.route("/dashboard")
def dashboard():
    """Render the logged-in user's dashboard with their notes and portal links."""
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        user = conn.execute(
            "SELECT id, username, email, role, bio FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        notes = conn.execute(
            "SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id",
            (user_id,),
        ).fetchall()
    finally:
        conn.close()

    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))

    return render_template("dashboard.html", user=user, notes=notes)
