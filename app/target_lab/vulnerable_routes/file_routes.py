"""V06 (CWE-22): Path traversal in file download endpoint."""

from __future__ import annotations

import os

from flask import Blueprint, Response, abort, current_app, request

from app.target_lab.config import SAMPLE_FILES_DIR

file_bp = Blueprint("files", __name__)


@file_bp.route("/download")
def download_file():
    """Download a sample lab file. VULNERABLE (V06 / CWE-22): unvalidated path join."""
    filename = request.args.get("file", "")
    if not filename:
        abort(400, description="Missing 'file' query parameter.")

    base_dir = str(current_app.config.get("SAMPLE_FILES_DIR", SAMPLE_FILES_DIR))
    # VULNERABLE (V06 / CWE-22): allows '../' path traversal outside SAMPLE_FILES_DIR
    target_path = os.path.join(base_dir, filename)
    if not os.path.isfile(target_path):
        abort(404, description="Requested file not found.")

    with open(target_path, "r", encoding="utf-8", errors="replace") as handle:
        content = handle.read()

    return Response(content, status=200, mimetype="text/plain")
