"""Deterministic pytest fixtures for the PatchZero target lab."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest
from flask import Flask
from flask.testing import FlaskClient

from app.target_lab.app import create_app
from app.target_lab.database import reset_database


@dataclass(frozen=True)
class LabPaths:
    """Isolated temporary filesystem paths for one test function."""

    root: Path
    db_path: Path
    sample_dir: Path
    uploads_dir: Path
    audit_log_path: Path
    traversal_marker_path: Path


@pytest.fixture()
def lab_paths(tmp_path: Path) -> LabPaths:
    """Create isolated per-test directories and seed the lab database."""
    db_path = tmp_path / "lab.db"
    sample_dir = tmp_path / "sample_files"
    uploads_dir = tmp_path / "uploads"
    audit_log_path = tmp_path / "lab_audit.log"
    traversal_marker_path = tmp_path / "secret_lab_note.txt"

    reset_database(
        db_path,
        reset_files=True,
        sample_dir=sample_dir,
        uploads_dir=uploads_dir,
        audit_log_path=audit_log_path,
        traversal_marker_path=traversal_marker_path,
    )
    return LabPaths(
        root=tmp_path,
        db_path=db_path,
        sample_dir=sample_dir,
        uploads_dir=uploads_dir,
        audit_log_path=audit_log_path,
        traversal_marker_path=traversal_marker_path,
    )


@pytest.fixture()
def lab_app(lab_paths: LabPaths) -> Iterator[Flask]:
    """Create an isolated Flask target lab instance in lab mode."""
    app = create_app(
        {
            "TESTING": True,
            "LAB_MODE": True,
            "DB_PATH": lab_paths.db_path,
            "SAMPLE_FILES_DIR": lab_paths.sample_dir,
            "UPLOADS_DIR": lab_paths.uploads_dir,
            "AUDIT_LOG_PATH": lab_paths.audit_log_path,
            "TRAVERSAL_MARKER_PATH": lab_paths.traversal_marker_path,
        }
    )
    yield app


@pytest.fixture()
def client(lab_app: Flask) -> FlaskClient:
    """Unauthenticated Flask test client."""
    return lab_app.test_client()


@pytest.fixture()
def alice_client(lab_app: Flask) -> FlaskClient:
    """Flask test client authenticated as standard user 'alice'."""
    c = lab_app.test_client()
    resp = c.post(
        "/login",
        data={"username": "alice", "password": "alice123"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return c


@pytest.fixture()
def admin_client(lab_app: Flask) -> FlaskClient:
    """Flask test client authenticated as 'admin'."""
    c = lab_app.test_client()
    resp = c.post(
        "/login",
        data={"username": "admin", "password": "admin123"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return c
