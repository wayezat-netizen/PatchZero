"""Test-only lab hooks registered ONLY when LAB_MODE is enabled in non-production."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from app.target_lab.database import SEED_USERS, reset_database

lab_hooks_bp = Blueprint("lab_hooks", __name__, url_prefix="/_lab")


@lab_hooks_bp.route("/health", methods=["GET"])
def lab_health():
    """Report target lab readiness and active configuration flags."""
    return jsonify(
        {
            "status": "ok",
            "lab_mode": bool(current_app.config.get("LAB_MODE", False)),
            "db_path": str(current_app.config.get("DB_PATH", "")),
        }
    )


@lab_hooks_bp.route("/reset", methods=["POST"])
def lab_reset():
    """Deterministically restore SQLite seed data and lab filesystem state."""
    result = reset_database(
        current_app.config["DB_PATH"],
        reset_files=True,
        sample_dir=current_app.config["SAMPLE_FILES_DIR"],
        uploads_dir=current_app.config["UPLOADS_DIR"],
        audit_log_path=current_app.config["AUDIT_LOG_PATH"],
        traversal_marker_path=current_app.config["TRAVERSAL_MARKER_PATH"],
    )
    return jsonify({"status": "reset_complete", **result}), 200


@lab_hooks_bp.route("/seed-info", methods=["GET"])
def lab_seed_info():
    """Return non-secret summary of seeded accounts and routes for test runners."""
    return jsonify(
        {
            "seeded_usernames": [u["username"] for u in SEED_USERS],
            "roles": {u["username"]: u["role"] for u in SEED_USERS},
        }
    )
