"""V10 (CWE-209): Verbose debug and traceback exposure in error responses."""

from __future__ import annotations

import traceback

from flask import Blueprint, current_app, jsonify, request

from app.target_lab.database import get_connection

error_bp = Blueprint("errors", __name__)


@error_bp.route("/item-lookup")
def item_lookup():
    """Look up an item by integer ID. VULNERABLE (V10 / CWE-209): leaks traceback."""
    raw_id = request.args.get("id", "")
    try:
        item_id = int(raw_id)
        conn = get_connection(current_app.config["DB_PATH"])
        try:
            row = conn.execute(
                "SELECT id, title, category, description FROM items WHERE id = ?",
                (item_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return jsonify({"found": False, "id": item_id}), 404
        return jsonify({"found": True, "item": dict(row)}), 200
    except Exception as exc:  # noqa: BLE001
        # VULNERABLE (V10 / CWE-209): returns raw exception message and full stack trace
        return (
            jsonify(
                {
                    "error": str(exc),
                    "exception_type": type(exc).__name__,
                    "traceback": traceback.format_exc(),
                }
            ),
            500,
        )
