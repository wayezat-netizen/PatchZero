"""SQLite database initialization, deterministic seed data, and reset helpers."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path
from typing import Any

from app.target_lab.config import (
    AUDIT_LOG_PATH,
    DEFAULT_DB_PATH,
    SAMPLE_FILES_DIR,
    TRAVERSAL_MARKER_PATH,
    UPLOADS_DIR,
)
from app.target_lab.vulnerable_routes.password_utils import hash_password

SEED_USERS: tuple[dict[str, str], ...] = (
    {
        "username": "admin",
        "email": "admin@patchzero.lab",
        "password": "admin123",
        "role": "admin",
        "bio": "Lab administrator account",
    },
    {
        "username": "alice",
        "email": "alice@patchzero.lab",
        "password": "alice123",
        "role": "user",
        "bio": "Regular developer user",
    },
    {
        "username": "bob",
        "email": "bob@patchzero.lab",
        "password": "bob123",
        "role": "user",
        "bio": "Security reviewer user",
    },
)

SEED_ITEMS: tuple[dict[str, str], ...] = (
    {
        "title": "Flask Security Checklist",
        "category": "documentation",
        "description": "Baseline guidelines for Flask routing and template escaping.",
    },
    {
        "title": "SQLite Parameterization Guide",
        "category": "database",
        "description": "Using bound parameters instead of string concatenation in SQLite.",
    },
    {
        "title": "PatchZero Lab Overview",
        "category": "lab",
        "description": "Local benchmark portal with isolated CWE cases V01 through V18.",
    },
    {
        "title": "File Handling Policy",
        "category": "storage",
        "description": "Allowlist extensions and enforce root directory containment.",
    },
)

SEED_COMMENTS: tuple[dict[str, str], ...] = (
    {
        "author": "alice",
        "body": "Welcome to the PatchZero target portal.",
    },
    {
        "author": "bob",
        "body": "Baseline search and file download workflows are active.",
    },
)

SEED_NOTES: tuple[dict[str, Any], ...] = (
    {
        "id": 1,
        "owner_username": "alice",
        "title": "Alice Sprint Note",
        "content": "Review static analysis baseline before running patches.",
    },
    {
        "id": 2,
        "owner_username": "bob",
        "title": "Bob Private Note",
        "content": "PRIVATE_BOB_NOTE_CONTENT_IDOR_LAB_SENTINEL",
    },
)

SAMPLE_FILES_CONTENT: dict[str, str] = {
    "welcome.txt": "Welcome to PatchZero Target Lab.\nThis file is safe for public lab download.\n",
    "policy.txt": "PatchZero Lab Policy: Run dynamic checks only against approved local lab targets.\n",
}


def get_connection(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory, foreign keys, and lock timeout enabled."""
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Create the lab database schema."""
    conn.executescript(
        """
        DROP TABLE IF EXISTS notes;
        DROP TABLE IF EXISTS comments;
        DROP TABLE IF EXISTS items;
        DROP TABLE IF EXISTS users;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            bio TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL
        );

        CREATE TABLE comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE notes (
            id INTEGER PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users (id)
        );
        """
    )


def seed_data(conn: sqlite3.Connection) -> dict[str, int]:
    """Insert deterministic seed records into the SQLite database."""
    user_ids: dict[str, int] = {}
    for user in SEED_USERS:
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, bio)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                user["username"],
                user["email"],
                hash_password(user["password"]),
                user["role"],
                user["bio"],
            ),
        )
        user_ids[user["username"]] = int(cur.lastrowid)

    for item in SEED_ITEMS:
        conn.execute(
            "INSERT INTO items (title, category, description) VALUES (?, ?, ?)",
            (item["title"], item["category"], item["description"]),
        )

    for comment in SEED_COMMENTS:
        conn.execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)",
            (comment["author"], comment["body"]),
        )

    for note in SEED_NOTES:
        owner_id = user_ids[note["owner_username"]]
        conn.execute(
            "INSERT INTO notes (id, owner_id, title, content) VALUES (?, ?, ?, ?)",
            (note["id"], owner_id, note["title"], note["content"]),
        )

    conn.commit()
    return {
        "users": len(SEED_USERS),
        "items": len(SEED_ITEMS),
        "comments": len(SEED_COMMENTS),
        "notes": len(SEED_NOTES),
    }


def reset_lab_filesystem(
    *,
    sample_dir: Path = SAMPLE_FILES_DIR,
    uploads_dir: Path = UPLOADS_DIR,
    audit_log_path: Path = AUDIT_LOG_PATH,
    traversal_marker_path: Path = TRAVERSAL_MARKER_PATH,
) -> None:
    """Restore sample files, clean runtime uploads, and reset lab marker/log."""
    if sample_dir.exists():
        shutil.rmtree(sample_dir)
    sample_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in SAMPLE_FILES_CONTENT.items():
        (sample_dir / filename).write_text(content, encoding="utf-8")

    if uploads_dir.exists():
        for entry in uploads_dir.iterdir():
            if entry.name == ".gitkeep":
                continue
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()
    else:
        uploads_dir.mkdir(parents=True, exist_ok=True)
    gitkeep = uploads_dir / ".gitkeep"
    if not gitkeep.exists():
        gitkeep.write_text("", encoding="utf-8")

    traversal_marker_path.write_text(
        "PATCHZERO_LAB_TRAVERSAL_MARKER_ONLY\n",
        encoding="utf-8",
    )

    if audit_log_path.exists():
        audit_log_path.unlink()


def reset_database(
    db_path: Path | str | None = None,
    *,
    reset_files: bool = True,
    sample_dir: Path = SAMPLE_FILES_DIR,
    uploads_dir: Path = UPLOADS_DIR,
    audit_log_path: Path = AUDIT_LOG_PATH,
    traversal_marker_path: Path = TRAVERSAL_MARKER_PATH,
) -> dict[str, Any]:
    """Deterministically recreate the lab SQLite database and optional sample files."""
    resolved_db = Path(db_path or DEFAULT_DB_PATH)
    resolved_db.parent.mkdir(parents=True, exist_ok=True)

    conn = get_connection(resolved_db)
    try:
        init_schema(conn)
        counts = seed_data(conn)
    finally:
        conn.close()

    if reset_files:
        reset_lab_filesystem(
            sample_dir=sample_dir,
            uploads_dir=uploads_dir,
            audit_log_path=audit_log_path,
            traversal_marker_path=traversal_marker_path,
        )

    return {
        "db_path": str(resolved_db),
        "seeded": counts,
    }
