"""Unit tests ensuring lab-mode test hooks are disabled outside non-prod lab mode."""

from __future__ import annotations

import pytest

from app.target_lab.app import create_app
from app.target_lab.config import is_lab_mode_enabled, is_production_env


def test_lab_hooks_available_only_in_lab_mode(lab_paths, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test-only /_lab/* endpoints must return 200 in lab mode and 404 when disabled."""
    monkeypatch.delenv("PATCHZERO_ENV", raising=False)
    monkeypatch.delenv("FLASK_ENV", raising=False)

    lab_enabled_app = create_app(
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
    assert lab_enabled_app.test_client().get("/_lab/health").status_code == 200

    lab_disabled_app = create_app(
        {
            "TESTING": True,
            "LAB_MODE": False,
            "DB_PATH": lab_paths.db_path,
            "SAMPLE_FILES_DIR": lab_paths.sample_dir,
            "UPLOADS_DIR": lab_paths.uploads_dir,
            "AUDIT_LOG_PATH": lab_paths.audit_log_path,
            "TRAVERSAL_MARKER_PATH": lab_paths.traversal_marker_path,
        }
    )
    disabled_client = lab_disabled_app.test_client()
    assert disabled_client.get("/_lab/health").status_code == 404
    assert disabled_client.post("/_lab/reset").status_code == 404
    assert disabled_client.get("/_lab/seed-info").status_code == 404


def test_production_env_forces_lab_mode_off(lab_paths, monkeypatch: pytest.MonkeyPatch) -> None:
    """Production environment variables must always block lab-mode test hooks."""
    monkeypatch.setenv("PATCHZERO_ENV", "production")
    monkeypatch.setenv("PATCHZERO_LAB_MODE", "true")

    assert is_production_env() is True
    assert is_lab_mode_enabled(override=True) is False

    prod_app = create_app(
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
    assert prod_app.config["LAB_MODE"] is False
    assert prod_app.test_client().get("/_lab/health").status_code == 404
