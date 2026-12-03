"""Registration, logout, and V01 (CWE-89) SQL injection vulnerable login route."""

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
from app.target_lab.vulnerable_routes.password_utils import hash_password

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new standard lab user account."""
    if request.method == "GET":
        return render_template("register.html")

    username = (request.form.get("username") or "").strip()
    email = (request.form.get("email") or "").strip()
    password = request.form.get("password") or ""

    if not username or not email or not password:
        return render_template("register.html", error="All fields are required."), 400

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if existing is not None:
            return render_template("register.html", error="Username already exists."), 409

        conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, bio)
            VALUES (?, ?, ?, 'user', '')
            """,
            (username, email, hash_password(password)),
        )
        conn.commit()
    finally:
        conn.close()

    flash("Registration successful. Please sign in.")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user. V01 (CWE-89): Unparameterized SQL query enables SQLi."""
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username") or ""
    password = request.form.get("password") or ""
    pwd_hash = hash_password(password)

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        # VULNERABLE (V01 / CWE-89): direct string interpolation into SQL query
        query = (
            "SELECT id, username, email, role FROM users "
            f"WHERE username = '{username}' AND password_hash = '{pwd_hash}'"
        )
        user = conn.execute(query).fetchone()
    finally:
        conn.close()

    if user is None:
        return render_template("login.html", error="Invalid username or password."), 401

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    return redirect(url_for("portal.dashboard"))


@auth_bp.route("/logout", methods=["GET", "POST"])
def logout():
    """Clear the active user session."""
    session.clear()
    return redirect(url_for("auth.login"))
