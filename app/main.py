"""PatchZero FastAPI application entry point (Spec Sec 11.1, 12.1)."""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI

from app.api.routes import create_v1_router
from app.core.orchestrator.job_service import JobService
from app.core.storage import PatchZeroStore, resolve_storage_paths


def create_api_app(*, artifacts_root: Path | None = None, db_path: Path | None = None) -> FastAPI:
    load_dotenv(override=False)
    repo_root = Path(__file__).resolve().parents[1]
    art_root, db = resolve_storage_paths(repo_root, artifacts_root=artifacts_root, db_path=db_path)

    store = PatchZeroStore(db)
    service = JobService(store=store, artifacts_root=art_root, repo_root=repo_root)

    api = FastAPI(
        title="PatchZero API",
        version="1.0.0",
        description="Autonomous Red-Team & Self-Healing Developer Security Platform API",
    )
    api.state.job_service = service
    api.include_router(create_v1_router(service))
    return api


app = create_api_app()
