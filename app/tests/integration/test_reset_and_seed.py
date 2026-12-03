"""Integration tests for deterministic lab reset, seeding, and CLI reset."""

from __future__ import annotations

import json

from app.target_lab.database import get_connection
from app.target_lab.reset import main as reset_cli_main


def test_http_lab_reset_restores_clean_seed_state(client, alice_client, lab_paths) -> None:
    """Mutate comments, uploads, and audit log, then confirm /_lab/reset restores baseline."""
    alice_client.post("/comments", data={"body": "Temporary comment to wipe"})
    (lab_paths.uploads_dir / "temp_artifact.txt").write_text("temp", encoding="utf-8")
    lab_paths.audit_log_path.write_text("temp log", encoding="utf-8")

    resp = client.post("/_lab/reset")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["status"] == "reset_complete"
    assert payload["seeded"] == {"users": 3, "items": 4, "comments": 2, "notes": 2}

    conn = get_connection(lab_paths.db_path)
    try:
        comments = conn.execute("SELECT body FROM comments").fetchall()
        assert len(comments) == 2
        assert all("Temporary comment" not in row["body"] for row in comments)
    finally:
        conn.close()

    assert not (lab_paths.uploads_dir / "temp_artifact.txt").exists()
    assert not lab_paths.audit_log_path.exists()
    assert (lab_paths.sample_dir / "welcome.txt").is_file()


def test_cli_reset_restores_database_deterministically(tmp_path, capsys) -> None:
    """Run python -m app.target_lab.reset main() against an isolated path."""
    db_file = tmp_path / "cli_lab.db"
    exit_code = reset_cli_main(["--db-path", str(db_file), "--no-files"])
    assert exit_code == 0

    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["status"] == "reset_complete"
    assert output["seeded"]["users"] == 3
    assert db_file.is_file()
