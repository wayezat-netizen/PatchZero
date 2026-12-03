"""V14 (CWE-942): Overly permissive CORS policy reflecting arbitrary origins."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.target_lab.database import get_connection

cors_bp = Blueprint("cors_api", __name__)


@cors_bp.route("/api/public-summary")
def public_summary():
    """Return summary counts with insecure CORS headers (V14 / CWE-942)."""
    conn = get_connection(current_app.config["DB_PATH"])
    try:
        items_count = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        comments_count = conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0]
    finally:
        conn.close()

    response = jsonify({"items": items_count, "comments": comments_count})
    origin = request.headers.get("Origin")
    if origin:
        # VULNERABLE (V14 / CWE-942): reflects arbitrary Origin with credentials enabled
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    else:
        response.headers["Access-Control-Allow-Origin"] = "*"
    return response
