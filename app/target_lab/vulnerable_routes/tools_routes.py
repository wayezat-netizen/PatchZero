"""V12 (CWE-78): OS command injection pattern in diagnostic checksum tool."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from app.target_lab.config import SAMPLE_FILES_DIR

tools_bp = Blueprint("tools", __name__)


@tools_bp.route("/tools/checksum")
def file_checksum():
    """Compute file checksum and echo diagnostic status. VULNERABLE (V12 / CWE-78)."""
    filename = request.args.get("filename", "")
    if not filename:
        return jsonify({"error": "filename query parameter is required"}), 400

    # VULNERABLE (V12 / CWE-78): concatenates user input into shell=True command
    proc = subprocess.run(
        f"echo CHECKING:{filename}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=3,
        check=False,
    )

    sample_dir = Path(current_app.config.get("SAMPLE_FILES_DIR", SAMPLE_FILES_DIR))
    candidate = sample_dir / Path(filename).name
    sha256 = None
    if candidate.is_file():
        sha256 = hashlib.sha256(candidate.read_bytes()).hexdigest()

    return jsonify(
        {
            "filename": filename,
            "sha256": sha256,
            "diag_output": proc.stdout.strip(),
            "returncode": proc.returncode,
        }
    )
