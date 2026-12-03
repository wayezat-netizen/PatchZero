"""V03 (CWE-79): Reflected XSS in catalog search."""

from __future__ import annotations

from flask import Blueprint, current_app, render_template, request

from app.target_lab.database import get_connection

search_bp = Blueprint("search", __name__)


@search_bp.route("/search")
def search_items():
    """Search lab items. VULNERABLE (V03 / CWE-79): unescaped reflection of query."""
    query = request.args.get("q", "")
    conn = get_connection(current_app.config["DB_PATH"])
    try:
        if query:
            pattern = f"%{query}%"
            items = conn.execute(
                """
                SELECT id, title, category, description
                FROM items
                WHERE title LIKE ? OR category LIKE ? OR description LIKE ?
                ORDER BY id
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            items = conn.execute(
                "SELECT id, title, category, description FROM items ORDER BY id"
            ).fetchall()
    finally:
        conn.close()

    # search.html renders {{ query | safe }} (V03 / CWE-79)
    return render_template("search.html", query=query, items=items)
