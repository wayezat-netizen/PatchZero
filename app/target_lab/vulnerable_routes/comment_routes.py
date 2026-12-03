"""V04 (CWE-79): Stored XSS in feedback comments."""

from __future__ import annotations

from flask import (
    Blueprint,
    current_app,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.target_lab.database import get_connection

comment_bp = Blueprint("comments", __name__)


@comment_bp.route("/comments", methods=["GET", "POST"])
def comments():
    """List and submit feedback comments. VULNERABLE (V04 / CWE-79): unescaped render."""
    conn = get_connection(current_app.config["DB_PATH"])
    try:
        if request.method == "POST":
            body = (request.form.get("body") or "").strip()
            author = session.get("username") or (request.form.get("author") or "guest").strip()
            if not body:
                rows = conn.execute(
                    "SELECT id, author, body, created_at FROM comments ORDER BY id DESC"
                ).fetchall()
                return (
                    render_template(
                        "comments.html",
                        comments=rows,
                        error="Comment body cannot be empty.",
                    ),
                    400,
                )
            conn.execute(
                "INSERT INTO comments (author, body) VALUES (?, ?)",
                (author, body),
            )
            conn.commit()
            return redirect(url_for("comments.comments"))

        rows = conn.execute(
            "SELECT id, author, body, created_at FROM comments ORDER BY id DESC"
        ).fetchall()
    finally:
        conn.close()

    # comments.html renders {{ comment['body'] | safe }} (V04 / CWE-79)
    return render_template("comments.html", comments=rows)
