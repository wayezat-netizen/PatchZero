"""FastAPI /api/v1 routes for PatchZero (Spec Sec 11.1-11.2)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse

from app.agents.llm_provider import LLMProviderError
from app.api.schemas import ProjectDescriptorRequest, StartScanRequest, VerifyFindingRequest
from app.core.intake.intake_manager import (
    IntakeError,
    create_project_from_files,
    create_project_from_github,
    create_project_from_local_lab,
    create_project_from_url,
    create_project_from_zip,
)
from app.core.orchestrator.job_service import JobService
from app.core.reporting.report_service import build_html_report, build_json_report


def _error_response(status_code: int, code: str, message: str, details: Any = None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "details": details,
                "request_id": str(uuid4()),
            }
        },
    )


def create_v1_router(job_service: JobService) -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    @router.get("/health")
    def health() -> dict[str, Any]:
        return job_service.health_status()

    @router.get("/projects")
    def list_projects() -> list[dict[str, Any]]:
        return job_service.store.list_projects()

    @router.post("/projects", status_code=201)
    async def create_project(
        request: Request,
        file: UploadFile | None = File(default=None),
        files: list[UploadFile] | None = File(default=None),
        name: str | None = Form(default=None),
    ) -> Any:
        artifacts_root = job_service.artifacts_root
        content_type = request.headers.get("content-type", "")
        try:
            if "application/json" in content_type:
                body = ProjectDescriptorRequest(**(await request.json()))
                if body.source_type == "local_lab":
                    lab_path = job_service.repo_root / "app" / "target_lab"
                    record = create_project_from_local_lab(
                        name=body.name,
                        lab_source_root=lab_path,
                        artifacts_root=artifacts_root,
                    )
                elif body.source_type == "github":
                    record = create_project_from_github(
                        name=body.name,
                        repo_url=body.repo_url or "",
                        artifacts_root=artifacts_root,
                    )
                else:
                    record = create_project_from_url(
                        name=body.name,
                        target_url=body.target_url or "",
                        authorized=body.authorized,
                        lab_mode=body.lab_mode,
                        artifacts_root=artifacts_root,
                    )
            elif file is not None:
                raw_bytes = await file.read()
                record = create_project_from_zip(
                    name=name or (file.filename or "upload.zip"),
                    zip_bytes=raw_bytes,
                    artifacts_root=artifacts_root,
                    filename=file.filename or "upload.zip",
                )
            elif files:
                file_pairs = [(f.filename or "file.txt", await f.read()) for f in files]
                record = create_project_from_files(
                    name=name or "Selected Files",
                    files=file_pairs,
                    artifacts_root=artifacts_root,
                )
            else:
                return _error_response(400, "INVALID_INPUT", "Provide a JSON source descriptor or multipart ZIP/files.")
        except IntakeError as exc:
            return _error_response(exc.status_code, exc.code, str(exc))
        except ValueError as exc:
            return _error_response(422, "VALIDATION_ERROR", str(exc))

        data = record.model_dump(mode="json")
        job_service.store.save_project(data)
        return data

    @router.get("/projects/{project_id}")
    def get_project(project_id: str) -> Any:
        project = job_service.store.get_project(project_id)
        if project is None:
            return _error_response(404, "NOT_FOUND", f"Project '{project_id}' not found.")
        return project

    @router.post("/scans", status_code=202)
    def start_scan(req: StartScanRequest) -> Any:
        try:
            selected = {c.strip().upper() for c in req.selected_cases} if req.selected_cases else None
            job = job_service.start_scan(
                project_id=req.project_id,
                mode=req.mode,
                scope=req.scope,
                timeout_seconds=req.timeout_seconds,
                run_async=req.run_async,
                selected_cases=selected,
            )
            return job
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except ValueError as exc:
            return _error_response(400, "INVALID_INPUT", str(exc))

    @router.get("/scans")
    def list_scans() -> list[dict[str, Any]]:
        return job_service.store.list_jobs()

    @router.get("/scans/{job_id}")
    def get_scan(job_id: str) -> Any:
        job = job_service.store.get_job(job_id)
        if job is None:
            return _error_response(404, "NOT_FOUND", f"Scan job '{job_id}' not found.")
        return job

    @router.post("/scans/{job_id}/stop")
    def stop_scan(job_id: str) -> Any:
        job = job_service.stop_job(job_id)
        if job is None:
            return _error_response(404, "NOT_FOUND", f"Scan job '{job_id}' not found.")
        return job

    @router.get("/scans/{job_id}/events")
    def get_events(job_id: str, offset: int = Query(default=0, ge=0), limit: int = Query(default=200, ge=1, le=500)) -> Any:
        if job_service.store.get_job(job_id) is None:
            return _error_response(404, "NOT_FOUND", f"Scan job '{job_id}' not found.")
        return job_service.store.get_events(job_id, offset=offset, limit=limit)

    @router.get("/scans/{job_id}/findings")
    def get_findings(
        job_id: str,
        severity: str | None = None,
        status: str | None = None,
        language: str | None = None,
        cwe: str | None = None,
    ) -> Any:
        if job_service.store.get_job(job_id) is None:
            return _error_response(404, "NOT_FOUND", f"Scan job '{job_id}' not found.")
        return job_service.store.get_findings(job_id, severity=severity, status=status, language=language, cwe=cwe)

    @router.get("/findings/{finding_id}")
    def get_finding(finding_id: str) -> Any:
        finding = job_service.store.get_finding(finding_id)
        if finding is None:
            return _error_response(404, "NOT_FOUND", f"Finding '{finding_id}' not found.")
        return finding

    @router.post("/findings/{finding_id}/explain")
    def explain_finding(finding_id: str) -> Any:
        try:
            return job_service.explain_finding(finding_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except LLMProviderError as exc:
            return _error_response(400, "LLM_ERROR", str(exc))

    @router.post("/findings/{finding_id}/verify")
    def verify_finding(finding_id: str, body: VerifyFindingRequest | None = None) -> Any:
        try:
            return job_service.verify_finding(finding_id, scope=body.scope if body else None)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))

    @router.post("/findings/{finding_id}/patch-proposals")
    def propose_patch(finding_id: str) -> Any:
        try:
            return job_service.propose_patch(finding_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except LLMProviderError as exc:
            return _error_response(400, "LLM_ERROR", str(exc))

    @router.post("/patches/{patch_id}/apply")
    def apply_patch(patch_id: str) -> Any:
        try:
            return job_service.apply_patch(patch_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except Exception as exc:
            return _error_response(409, "APPLY_FAILED", str(exc))

    @router.post("/patches/{patch_id}/verify")
    def verify_patch(patch_id: str) -> Any:
        try:
            return job_service.verify_patch(patch_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))

    @router.post("/patches/{patch_id}/rollback")
    def rollback_patch(patch_id: str) -> Any:
        try:
            return job_service.rollback_patch(patch_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except ValueError as exc:
            return _error_response(409, "ROLLBACK_FAILED", str(exc))

    @router.post("/patches/{patch_id}/reject")
    def reject_patch(patch_id: str) -> Any:
        try:
            return job_service.reject_patch(patch_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))

    @router.post("/patches/{patch_id}/regenerate")
    def regenerate_patch(patch_id: str) -> Any:
        try:
            return job_service.regenerate_patch(patch_id)
        except KeyError as exc:
            return _error_response(404, "NOT_FOUND", str(exc))
        except LLMProviderError as exc:
            return _error_response(400, "LLM_ERROR", str(exc))

    @router.get("/reports/{job_id}")
    def get_report(job_id: str, format: str = Query(default="json", pattern="^(json|html)$")) -> Any:
        job = job_service.store.get_job(job_id)
        if job is None:
            return _error_response(404, "NOT_FOUND", f"Scan job '{job_id}' not found.")
        project = job_service.store.get_project(job["project_id"])
        if project is None:
            return _error_response(404, "NOT_FOUND", "Associated project not found.")

        report_data = build_json_report(
            project=project,
            job=job,
            findings=job_service.store.get_findings(job_id),
            patches=job_service.store.list_patches(job_id),
            verifications=job_service.store.list_verifications(job_id),
            events=job_service.store.get_events(job_id, limit=500),
        )
        if format == "html":
            return HTMLResponse(content=build_html_report(report_data))
        return report_data

    return router
