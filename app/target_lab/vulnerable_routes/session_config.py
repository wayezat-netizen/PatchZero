"""V09 (CWE-614 / CWE-1004): Weak session cookie flags configuration."""

from __future__ import annotations

from flask import Flask


def apply_session_cookie_config(app: Flask) -> None:
    """Configure session cookies. VULNERABLE (V09 / CWE-614, CWE-1004): insecure flags."""
    app.config["SESSION_COOKIE_HTTPONLY"] = False
    app.config["SESSION_COOKIE_SECURE"] = False
    app.config["SESSION_COOKIE_SAMESITE"] = None
