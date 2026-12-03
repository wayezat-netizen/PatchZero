"""V17 (CWE-532): Insertion of sensitive information into log files."""

from __future__ import annotations

import logging
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from app.target_lab.config import AUDIT_LOG_PATH

audit_logger = logging.getLogger("patchzero.target_lab.audit")
logging_bp = Blueprint("audit_logging", __name__)


def record_auth_audit(
    username: str,
    secret_value: str,
    *,
    log_path: Path | None = None,
) -> str:
    """Write an authentication audit line. VULNERABLE (V17 / CWE-532): logs plaintext secret."""
    # VULNERABLE (V17 / CWE-532): plaintext password/token written to log stream and file
    entry = f"AUTH_AUDIT username={username} password={secret_value}"
    audit_logger.info(entry)
    target = log_path or AUDIT_LOG_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(entry + "\n")
    return entry


@logging_bp.route("/api/auth-audit", methods=["POST"])
def auth_audit_endpoint():
    """Record an auth audit event for lab logging tests."""
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    secret_value = str(payload.get("password") or "")
    if not username or not secret_value:
        return jsonify({"error": "username and password are required"}), 400

    log_path = Path(current_app.config.get("AUDIT_LOG_PATH", AUDIT_LOG_PATH))
    record_auth_audit(username, secret_value, log_path=log_path)
    return jsonify({"recorded": True, "username": username}), 201
