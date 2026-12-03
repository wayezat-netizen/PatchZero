"""V05 (CWE-798): Hardcoded signing secret used for lab API tokens."""

from __future__ import annotations

import hashlib
import hmac

from flask import Blueprint, jsonify, request

# VULNERABLE (V05 / CWE-798): Hardcoded synthetic secret literal in source code
LAB_TOKEN_SIGNING_SECRET = "pz_lab_hardcoded_secret_key_9f8a7b6c5d"

token_bp = Blueprint("tokens", __name__)


def sign_lab_token(subject: str) -> str:
    """Create a deterministic HMAC-SHA256 signature for a lab subject."""
    return hmac.new(
        LAB_TOKEN_SIGNING_SECRET.encode("utf-8"),
        subject.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_lab_token(subject: str, signature: str) -> bool:
    """Verify a token signature using the configured secret."""
    expected = sign_lab_token(subject)
    return hmac.compare_digest(expected, signature)


@token_bp.route("/api/token-verify", methods=["POST"])
def token_verify_endpoint():
    """Verify a signed lab token payload."""
    payload = request.get_json(silent=True) or {}
    subject = str(payload.get("subject") or "")
    signature = str(payload.get("signature") or "")
    if not subject or not signature:
        return jsonify({"valid": False, "error": "subject and signature are required"}), 400
    is_valid = verify_lab_token(subject, signature)
    status = 200 if is_valid else 401
    return jsonify({"valid": is_valid, "subject": subject}), status
