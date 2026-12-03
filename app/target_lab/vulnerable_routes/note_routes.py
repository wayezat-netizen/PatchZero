"""V08 (CWE-639): Insecure Direct Object Reference (IDOR) on user notes."""

from __future__ import annotations

from flask import Blueprint, current_app, redirect, render_template, session, url_for

from app.target_lab.database import get_connection

note_bp = Blueprint("notes", __name__)


@note_bp.route("/notes/<int:note_id>")
def view_note(note_id: int):
    """View a user note by ID. VULNERABLE (V08 / CWE-639): missing owner authorization."""
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    conn = get_connection(current_app.config["DB_PATH"])
    try:
        # VULNERABLE (V08 / CWE-639): does not filter by owner_id == user_id
        note = conn.execute(
            "SELECT id, owner_id, title, content FROM notes WHERE id = ?",
            (note_id,),
        ).fetchone()
    finally:
        conn.close()

    if note is None:
        return render_template("note.html", note=None), 404
    return render_template("note.html", note=note)
