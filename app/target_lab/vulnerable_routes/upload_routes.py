"""V11 (CWE-434): Unrestricted file upload without allowlist or filename sanitization."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request, session, redirect, url_for

from app.target_lab.config import UPLOADS_DIR

upload_bp = Blueprint("uploads", __name__)


@upload_bp.route("/upload", methods=["GET", "POST"])
def upload_file():
    """Upload a file into the lab uploads folder. VULNERABLE (V11 / CWE-434)."""
    if not session.get("user_id"):
        return redirect(url_for("auth.login"))

    if request.method == "GET":
        uploads_dir = Path(current_app.config.get("UPLOADS_DIR", UPLOADS_DIR))
        files = sorted(
            p.name for p in uploads_dir.iterdir() if p.is_file() and p.name != ".gitkeep"
        ) if uploads_dir.exists() else []
        return render_template("upload.html", files=files)

    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "No file provided."}), 400

    uploads_dir = Path(current_app.config.get("UPLOADS_DIR", UPLOADS_DIR))
    uploads_dir.mkdir(parents=True, exist_ok=True)

    # VULNERABLE (V11 / CWE-434): accepts arbitrary file extensions (.py, .html, .exe, etc.)
    # and trusts uploaded.filename directly without secure_filename() or content validation.
    dest_path = os.path.join(str(uploads_dir), uploaded.filename)
    uploaded.save(dest_path)

    return (
        jsonify(
            {
                "status": "uploaded",
                "filename": uploaded.filename,
                "size_bytes": os.path.getsize(dest_path),
            }
        ),
        201,
    )
