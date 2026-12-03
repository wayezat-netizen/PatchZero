"""V15 (CWE-693): Missing HTTP security headers middleware."""

from __future__ import annotations

from flask import Flask, Response


def register_security_headers(app: Flask) -> None:
    """Register response header hook. VULNERABLE (V15 / CWE-693): headers omitted."""

    @app.after_request
    def _after_request(response: Response) -> Response:
        # VULNERABLE (V15 / CWE-693): X-Content-Type-Options, X-Frame-Options,
        # Content-Security-Policy, and Referrer-Policy are intentionally omitted.
        return response
