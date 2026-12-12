"""Configuration and lab-mode safety guard for PatchZero target lab."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_LAB_DIR.parents[1]
DEFAULT_DB_PATH = BASE_LAB_DIR / "lab.db"
SAMPLE_FILES_DIR = BASE_LAB_DIR / "sample_files"
UPLOADS_DIR = BASE_LAB_DIR / "uploads"
AUDIT_LOG_PATH = BASE_LAB_DIR / "lab_audit.log"
TRAVERSAL_MARKER_PATH = BASE_LAB_DIR / "secret_lab_note.txt"


def is_production_env() -> bool:
    """Return True if the process is configured for production."""
    env_name = os.environ.get("PATCHZERO_ENV", "development").strip().lower()
    flask_env = os.environ.get("FLASK_ENV", "").strip().lower()
    return env_name == "production" or flask_env == "production"


def is_lab_mode_enabled(override: bool | None = None) -> bool:
    """Return True only when explicitly running in non-production lab mode."""
    if is_production_env():
        return False
    if override is not None:
        return bool(override)
    raw = os.environ.get("PATCHZERO_LAB_MODE", "true").strip().lower()
    return raw in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class LabConfig:
    """Immutable runtime settings for the target lab application."""

    host: str
    port: int
    db_path: Path
    lab_mode: bool
    secret_key: str

    @classmethod
    def from_env(
        cls,
        *,
        db_path: Path | str | None = None,
        lab_mode: bool | None = None,
    ) -> "LabConfig":
        raw_db = db_path or os.environ.get("PATCHZERO_LAB_DB_PATH")
        if raw_db is None or str(raw_db).strip() == "":
            resolved_db = DEFAULT_DB_PATH
        else:
            candidate = Path(raw_db)
            resolved_db = (candidate if candidate.is_absolute() else (REPO_ROOT / candidate)).resolve()
        resolved_lab_mode = is_lab_mode_enabled(lab_mode)
        secret_key = os.environ.get(
            "PATCHZERO_FLASK_SECRET",
            "dev-lab-session-key-change-locally",
        )
        return cls(
            host=os.environ.get("PATCHZERO_LAB_HOST", "127.0.0.1"),
            port=int(os.environ.get("PATCHZERO_LAB_PORT", "5001")),
            db_path=resolved_db,
            lab_mode=resolved_lab_mode,
            secret_key=secret_key,
        )
