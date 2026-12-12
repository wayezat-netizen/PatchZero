"""Flask application factory and runnable entrypoint for PatchZero target lab."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from flask import Flask

from app.target_lab.config import (
    AUDIT_LOG_PATH,
    SAMPLE_FILES_DIR,
    TRAVERSAL_MARKER_PATH,
    UPLOADS_DIR,
    LabConfig,
    is_production_env,
)
from app.target_lab.database import get_connection, reset_database, reset_lab_filesystem
from app.target_lab.vulnerable_routes.admin_routes import admin_bp
from app.target_lab.vulnerable_routes.auth_routes import auth_bp
from app.target_lab.vulnerable_routes.comment_routes import comment_bp
from app.target_lab.vulnerable_routes.cors_routes import cors_bp
from app.target_lab.vulnerable_routes.error_routes import error_bp
from app.target_lab.vulnerable_routes.file_routes import file_bp
from app.target_lab.vulnerable_routes.headers_middleware import register_security_headers
from app.target_lab.vulnerable_routes.lab_hooks import lab_hooks_bp
from app.target_lab.vulnerable_routes.logging_routes import logging_bp
from app.target_lab.vulnerable_routes.note_routes import note_bp
from app.target_lab.vulnerable_routes.portal_routes import portal_bp
from app.target_lab.vulnerable_routes.profile_routes import profile_bp
from app.target_lab.vulnerable_routes.redirect_routes import redirect_bp
from app.target_lab.vulnerable_routes.search_routes import search_bp
from app.target_lab.vulnerable_routes.session_config import apply_session_cookie_config
from app.target_lab.vulnerable_routes.token_service import token_bp
from app.target_lab.vulnerable_routes.upload_routes import upload_bp


def create_app(config_overrides: dict[str, Any] | None = None) -> Flask:
    """Create and configure the intentionally vulnerable target lab Flask app."""
    overrides = dict(config_overrides or {})
    lab_cfg = LabConfig.from_env(
        db_path=overrides.get("DB_PATH"),
        lab_mode=overrides.get("LAB_MODE"),
    )

    template_dir = Path(__file__).resolve().parent / "templates"
    app = Flask(__name__, template_folder=str(template_dir))
    app.secret_key = str(overrides.get("SECRET_KEY", lab_cfg.secret_key))

    app.config["DB_PATH"] = Path(overrides.get("DB_PATH", lab_cfg.db_path))
    app.config["SAMPLE_FILES_DIR"] = Path(
        overrides.get("SAMPLE_FILES_DIR", SAMPLE_FILES_DIR)
    )
    app.config["UPLOADS_DIR"] = Path(overrides.get("UPLOADS_DIR", UPLOADS_DIR))
    app.config["AUDIT_LOG_PATH"] = Path(overrides.get("AUDIT_LOG_PATH", AUDIT_LOG_PATH))
    app.config["TRAVERSAL_MARKER_PATH"] = Path(
        overrides.get("TRAVERSAL_MARKER_PATH", TRAVERSAL_MARKER_PATH)
    )
    app.config["LAB_MODE"] = (
        False if is_production_env() else bool(overrides.get("LAB_MODE", lab_cfg.lab_mode))
    )

    for key, value in overrides.items():
        if key not in {"DB_PATH", "LAB_MODE"}:
            app.config[key] = value

    # V09 (CWE-614 / CWE-1004): session cookie configuration
    apply_session_cookie_config(app)
    # V15 (CWE-693): security headers middleware
    register_security_headers(app)

    # Core portal & isolated vulnerable blueprints
    app.register_blueprint(portal_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(search_bp)
    app.register_blueprint(comment_bp)
    app.register_blueprint(token_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(note_bp)
    app.register_blueprint(error_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(tools_bp)
    app.register_blueprint(redirect_bp)
    app.register_blueprint(cors_bp)
    app.register_blueprint(logging_bp)

    # Register test-only lab hooks ONLY when running in non-production lab mode
    if app.config["LAB_MODE"] and not is_production_env():
        app.register_blueprint(lab_hooks_bp)

    # Ensure baseline database, schema, and sample files exist on clean startup
    if not _has_lab_schema(app.config["DB_PATH"]):
        reset_database(
            app.config["DB_PATH"],
            reset_files=True,
            sample_dir=app.config["SAMPLE_FILES_DIR"],
            uploads_dir=app.config["UPLOADS_DIR"],
            audit_log_path=app.config["AUDIT_LOG_PATH"],
            traversal_marker_path=app.config["TRAVERSAL_MARKER_PATH"],
        )
    elif not app.config["SAMPLE_FILES_DIR"].exists():
        reset_lab_filesystem(
            sample_dir=app.config["SAMPLE_FILES_DIR"],
            uploads_dir=app.config["UPLOADS_DIR"],
            audit_log_path=app.config["AUDIT_LOG_PATH"],
            traversal_marker_path=app.config["TRAVERSAL_MARKER_PATH"],
        )

    return app


# Import tools_bp here to keep imports alphabetical in factory above
from app.target_lab.vulnerable_routes.tools_routes import tools_bp  # noqa: E402


def _has_lab_schema(db_path: Path) -> bool:
    """Return True only when the SQLite lab database exists and has its core tables."""
    if not db_path.is_file() or db_path.stat().st_size == 0:
        return False
    try:
        conn = get_connection(db_path)
        try:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            }
            return {"users", "items", "comments", "notes"}.issubset(tables)
        finally:
            conn.close()
    except Exception:
        return False


def main() -> None:
    """Run the local target lab development server."""
    load_dotenv(override=False)
    cfg = LabConfig.from_env()
    app = create_app()
    app.run(host=cfg.host, port=cfg.port, debug=False)


if __name__ == "__main__":
    main()
