"""V13 (CWE-601): Open redirect to untrusted external URLs."""

from __future__ import annotations

from flask import Blueprint, redirect, request

redirect_bp = Blueprint("redirects", __name__)


@redirect_bp.route("/go")
def open_redirect():
    """Redirect to 'next' destination. VULNERABLE (V13 / CWE-601): unvalidated URL."""
    next_url = request.args.get("next", "/dashboard")
    # VULNERABLE (V13 / CWE-601): redirects to any external URL without validation
    return redirect(next_url)
