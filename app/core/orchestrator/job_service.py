"""Asynchronous ScanJob orchestrator connecting Intake, SAST, DAST, and LangGraph Agents (Spec Sec 7, 11.1)."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import threading
from typing import Any
from uuid import uuid4

from app.agents.blue_team import propose_patch_for_finding
from app.agents.graph import build_patchzero_graph
from app.agents.llm_provider import LLMProviderError, get_llm_provider, resolve_provider_settings
from app.agents.planner import infer_case_id
from app.agents.red_team import LAB_TEST_CATALOG, verify_finding_in_lab
from app.agents.state import make_event
from app.analyzers.bandit_adapter import BanditAdapter
from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.analyzers.semgrep.adapter import SemgrepAdapter
from app.analyzers.web_dast import WebDastScanner, WebDastScopeError
from app.core.patches.schema import Patch
from app.core.patches.workspace import PatchWorkspace
from app.core.profiler.project_profiler import profile_project
from app.core.storage import PatchZeroStore
from app.core.verification.verifier import PatchVerifier
from app.target_lab.app import create_app
from app.target_lab.config import LabConfig
from app.target_lab.database import get_connection, reset_database


class JobService:
    """Manages background scan jobs and interactive finding/patch actions."""

    def __init__(self, *, store: PatchZeroStore, artifacts_root: Path, repo_root: Path | None = None) -> None:
        self.store = store
        self.artifacts_root = artifacts_root.resolve()
        self.repo_root = (repo_root or Path(__file__).resolve().parents[3]).resolve()
        self._cancel_flags: dict[str, threading.Event] = {}
        self._workspaces: dict[str, PatchWorkspace] = {}
        self._lock = threading.RLock()

    def _get_or_create_workspace(
        self,
        job_id: str,
        source_root: Path,
        *,
        existing_workspace_root: str | None = None,
        existing_workspace_id: str | None = None,
    ) -> PatchWorkspace:
        with self._lock:
            ws = self._workspaces.get(job_id)
            if ws is not None and ws.workspace_root.is_dir():
                return ws
            if existing_workspace_root:
                ws_root = Path(existing_workspace_root).resolve()
                snap_dir = (ws_root.parent / ".snapshots").resolve()
                if ws_root.is_dir() and snap_dir.is_dir():
                    ws = PatchWorkspace(
                        original_root=source_root,
                        workspace_root=ws_root,
                        snapshot_dir=snap_dir,
                        workspace_id=existing_workspace_id or ws_root.parent.name,
                        owns_temp_root=True,
                    )
                    self._workspaces[job_id] = ws
                    return ws
            ws_parent = self.artifacts_root / "workspaces"
            ws = PatchWorkspace.create(source_root, workspace_parent=ws_parent, workspace_id=f"ws-{job_id[:8]}")
            self._workspaces[job_id] = ws
            return ws

    def _create_isolated_lab_client(self, job_id: str):
        """Create an isolated Flask test_client backed by a temporary DB/uploads/log."""
        probe_root = (self.artifacts_root / "lab_probe_tmp" / job_id).resolve()
        db_path = probe_root / "probe_lab.db"
        uploads_dir = probe_root / "uploads"
        audit_log = probe_root / "probe_audit.log"
        sample_dir = self.repo_root / "app" / "target_lab" / "sample_files"
        marker_path = self.repo_root / "app" / "target_lab" / "secret_lab_note.txt"
        reset_database(
            db_path,
            reset_files=True,
            sample_dir=sample_dir,
            uploads_dir=uploads_dir,
            audit_log_path=audit_log,
            traversal_marker_path=marker_path,
        )
        lab_app = create_app(
            {
                "TESTING": True,
                "LAB_MODE": True,
                "DB_PATH": db_path,
                "SAMPLE_FILES_DIR": sample_dir,
                "UPLOADS_DIR": uploads_dir,
                "AUDIT_LOG_PATH": audit_log,
                "TRAVERSAL_MARKER_PATH": marker_path,
            }
        )
        return lab_app.test_client()

    def start_scan(
        self,
        *,
        project_id: str,
        mode: str = "REPORT_ONLY",
        scope: dict[str, Any] | None = None,
        timeout_seconds: int = 60,
        run_async: bool = True,
        selected_cases: set[str] | None = None,
    ) -> dict[str, Any]:
        project = self.store.get_project(project_id)
        if project is None:
            raise KeyError(f"Unknown project_id: {project_id}")

        job_id = f"job-{uuid4().hex[:12]}"
        norm_mode = mode.strip().upper()
        if norm_mode not in {"REPORT_ONLY", "ASSISTED_FIX"}:
            raise ValueError(f"Unsupported scan mode: {mode}")

        default_scope: dict[str, Any]
        if project["source_type"] == "website_url":
            default_scope = {
                "target_url": project["source_ref_redacted"],
                "authorized": True,
                "lab_mode": "127.0.0.1" in project["source_ref_redacted"] or "localhost" in project["source_ref_redacted"],
                "active_mode": False,
            }
        elif project["source_type"] == "local_lab":
            default_scope = {"lab_mode": True, "target_url": "testclient"}
        else:
            default_scope = {
                "lab_mode": False,
                "patch_static_candidates": True,
            }

        merged_scope = {**default_scope, **(scope or {})}
        if project["source_type"] in {"zip", "files", "github"} and norm_mode == "ASSISTED_FIX":
            merged_scope.setdefault("patch_static_candidates", True)

        job = {
            "job_id": job_id,
            "project_id": project_id,
            "mode": norm_mode,
            "status": "CREATED",
            "progress": 5,
            "scope_json": merged_scope,
            "coverage_json": {},
            "analyzer_runs_json": [],
            "workspace_id": None,
            "workspace_root": None,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "error_code": None,
            "error_message": None,
        }
        self.store.save_job(job)
        self.store.append_event(
            make_event(
                job_id=job_id,
                stage="SYSTEM",
                level="INFO",
                message=f"Scan job created for project '{project['name']}' in {norm_mode} mode.",
            )
        )

        cancel_event = threading.Event()
        self._cancel_flags[job_id] = cancel_event

        if run_async:
            t = threading.Thread(
                target=self._run_job,
                args=(job_id, project, norm_mode, dict(merged_scope), timeout_seconds, selected_cases, cancel_event),
                daemon=True,
            )
            t.start()
        else:
            self._run_job(job_id, project, norm_mode, dict(merged_scope), timeout_seconds, selected_cases, cancel_event)

        return self.store.get_job(job_id) or job

    def stop_job(self, job_id: str) -> dict[str, Any] | None:
        job = self.store.get_job(job_id)
        if job is None:
            return None
        flag = self._cancel_flags.get(job_id)
        if flag is not None:
            flag.set()
        if job["status"] not in {"COMPLETED", "REPORT_READY", "FAILED", "REJECTED", "CANCELLED"}:
            job["status"] = "CANCELLED"
            job["finished_at"] = datetime.now(timezone.utc).isoformat()
            self.store.save_job(job)
            self.store.append_event(
                make_event(
                    job_id=job_id,
                    stage="SYSTEM",
                    level="WARNING",
                    message="Scan job cancelled by user.",
                )
            )
        return job

    def _update_job_stage(self, job: dict[str, Any], status: str, progress: int) -> None:
        job["status"] = status
        job["progress"] = progress
        self.store.save_job(job)

    def _run_job(
        self,
        job_id: str,
        project: dict[str, Any],
        mode: str,
        scope: dict[str, Any],
        timeout_seconds: int,
        selected_cases: set[str] | None,
        cancel_event: threading.Event,
    ) -> None:
        job = self.store.get_job(job_id)
        assert job is not None
        try:
            if cancel_event.is_set():
                return
            self._update_job_stage(job, "PROFILED", 20)
            source_root = Path(project["original_snapshot"])

            findings_dicts: list[dict[str, Any]] = []
            if project["source_type"] == "website_url":
                self._update_job_stage(job, "SCANNING", 40)
                target_url = str(scope.get("target_url") or project["source_ref_redacted"])
                active_mode = bool(scope.get("active_mode", False))
                lab_mode = bool(scope.get("lab_mode", False))
                authorized = bool(scope.get("authorized", True))
                flask_client = self._create_isolated_lab_client(job_id) if target_url == "testclient" else None
                try:
                    dast_report = WebDastScanner().scan(
                        target_url="http://127.0.0.1:5001" if target_url == "testclient" else target_url,
                        project_id=project["project_id"],
                        job_id=job_id,
                        authorized=authorized,
                        lab_mode=lab_mode or target_url == "testclient",
                        active_mode=active_mode,
                        flask_client=flask_client,
                    )
                except WebDastScopeError as exc:
                    job["status"] = "REJECTED"
                    job["error_code"] = "SCOPE_BLOCKED"
                    job["error_message"] = str(exc)
                    job["finished_at"] = datetime.now(timezone.utc).isoformat()
                    self.store.save_job(job)
                    self.store.append_event(
                        make_event(job_id=job_id, stage="SYSTEM", level="ERROR", message=f"DAST blocked: {exc}")
                    )
                    return

                findings_dicts = [f.model_dump(mode="json") for f in dast_report.findings]
                job["analyzer_runs_json"] = [
                    {
                        "analyzer": "web_dast",
                        "status": "COMPLETED",
                        "version": "1.0",
                        "duration_ms": dast_report.duration_ms,
                        "exit_code": 0,
                        "error_code": None,
                        "error": dast_report.stopped_reason,
                    }
                ]
                job["coverage_json"] = {
                    "languages": {
                        "http": {
                            "eligible_files": len(dast_report.discovered_urls),
                            "files_analyzed": len(dast_report.discovered_urls),
                            "coverage_ratio": 1.0 if dast_report.discovered_urls else 0.0,
                            "analyzers": {"web_dast": {"status": "COMPLETED", "files_analyzed": len(dast_report.discovered_urls)}},
                            "status": "SUPPORTED" if dast_report.discovered_urls else "NOT_ANALYZED",
                            "patch_capable": False,
                        }
                    },
                    "source_files": 0,
                    "excluded_or_unrecognized_files": 0,
                    "truncated": False,
                    "note": (
                        f"Black-box DAST ({'active' if active_mode else 'passive'} mode): "
                        f"{len(dast_report.discovered_urls)} page(s) crawled, "
                        f"{dast_report.discovered_forms} form(s) inspected, "
                        f"{dast_report.requests_made} HTTP request(s)."
                    ),
                }
                self.store.save_job(job)
                self.store.append_event(
                    make_event(
                        job_id=job_id,
                        stage="SCAN",
                        level="INFO",
                        message=(
                            f"Web DAST ({'active' if active_mode else 'passive'}) completed: "
                            f"{len(dast_report.discovered_urls)} URL(s), {len(findings_dicts)} finding(s)."
                        ),
                    )
                )
            else:
                self._update_job_stage(job, "SCANNING", 40)
                profile = profile_project(source_root)
                report = AnalyzerOrchestrator().scan(
                    source_root,
                    profile,
                    project_id=project["project_id"],
                    job_id=job_id,
                    timeout_seconds=timeout_seconds,
                )
                job["coverage_json"] = report.coverage
                job["analyzer_runs_json"] = [
                    {
                        "analyzer": r.analyzer,
                        "status": r.status,
                        "version": r.version,
                        "duration_ms": r.duration_ms,
                        "exit_code": r.exit_code,
                        "error_code": r.error_code,
                        "error": r.error,
                    }
                    for r in report.analyzer_runs
                ]
                findings_dicts = [f.model_dump(mode="json") for f in report.findings]

                # Apply optional path exclusions from scope
                exclusions = [str(x).strip().replace("\\", "/") for x in (scope.get("exclusions") or []) if str(x).strip()]
                if exclusions:
                    findings_dicts = [
                        fd for fd in findings_dicts
                        if not any(
                            ex in str((fd.get("location") or {}).get("path") or "").replace("\\", "/")
                            for ex in exclusions
                        )
                    ]

                if project["source_type"] == "local_lab":
                    for fd in findings_dicts:
                        loc = fd.get("location") or {}
                        p = str(loc.get("path") or "").replace("\\", "/")
                        if p and not p.startswith("app/"):
                            loc["path"] = f"app/target_lab/{p}"
                if selected_cases:
                    filtered = []
                    seen: set[str] = set()
                    for fd in findings_dicts:
                        cid = infer_case_id(fd)
                        if cid in selected_cases and cid not in seen:
                            seen.add(cid)
                            filtered.append(fd)
                    findings_dicts = filtered
                elif project["source_type"] == "local_lab" and mode == "ASSISTED_FIX":
                    # Avoid sequential patch collisions when multiple analyzers match the same lab case
                    deduped = []
                    seen_cids: set[str] = set()
                    for fd in findings_dicts:
                        cid = infer_case_id(fd)
                        if cid:
                            if cid in seen_cids:
                                continue
                            seen_cids.add(cid)
                        deduped.append(fd)
                    findings_dicts = deduped

                self.store.append_event(
                    make_event(
                        job_id=job_id,
                        stage="SCAN",
                        level="INFO",
                        message=f"Static analysis completed with {len(findings_dicts)} candidate finding(s).",
                    )
                )

            if cancel_event.is_set():
                return

            self._update_job_stage(job, "TRIAGING", 65)
            ws: PatchWorkspace | None = None
            effective_mode = "REPORT_ONLY" if project["source_type"] == "website_url" else mode
            if effective_mode == "ASSISTED_FIX":
                ws_source = self.repo_root if project["source_type"] == "local_lab" else source_root
                ws = self._get_or_create_workspace(job_id, ws_source)
                job["workspace_id"] = ws.workspace_id
                job["workspace_root"] = str(ws.workspace_root)
                self.store.save_job(job)

            flask_client = None
            if project["source_type"] == "local_lab" and str(scope.get("target_url", "testclient")) == "testclient":
                flask_client = self._create_isolated_lab_client(job_id)

            def _on_event(ev: dict[str, Any]) -> None:
                self.store.append_event(ev)

            def _on_stage(status: str, progress: int) -> None:
                if not cancel_event.is_set():
                    self._update_job_stage(job, status, progress)

            compiled = build_patchzero_graph(
                workspace=ws,
                flask_client=flask_client,
                on_event=_on_event,
                on_stage=_on_stage,
            )
            final_state = compiled.invoke(
                {
                    "job_id": job_id,
                    "project_id": project["project_id"],
                    "workspace_id": ws.workspace_id if ws else "",
                    "workspace_root": str(ws.workspace_root) if ws else "",
                    "original_root": str(source_root),
                    "mode": effective_mode,
                    "scope": scope,
                    "project_profile": project.get("profile_json") or {},
                    "findings": findings_dicts,
                }
            )

            self.store.save_findings(job_id, final_state.get("findings") or [])
            for patch_dict in final_state.get("patches") or []:
                self.store.save_patch(job_id, patch_dict)
            for ver_dict in final_state.get("verifications") or []:
                self.store.save_verification(job_id, ver_dict)

            if not cancel_event.is_set():
                job["status"] = final_state.get("final_status") or ("REPORT_READY" if effective_mode == "REPORT_ONLY" else "COMPLETED")
                job["progress"] = 100
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
                self.store.save_job(job)
        except Exception as exc:
            job["status"] = "FAILED"
            job["error_code"] = "JOB_EXECUTION_ERROR"
            job["error_message"] = f"{type(exc).__name__}: {exc}"
            job["finished_at"] = datetime.now(timezone.utc).isoformat()
            self.store.save_job(job)
            self.store.append_event(
                make_event(
                    job_id=job_id,
                    stage="SYSTEM",
                    level="ERROR",
                    message=f"Job failed: {type(exc).__name__}: {exc}",
                )
            )

    def explain_finding(self, finding_id: str) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")
        provider = get_llm_provider()
        loc = finding.get("location") or {}
        excerpt = ""
        if finding.get("evidence"):
            excerpt = str(finding["evidence"][0].get("source_excerpt") or finding["evidence"][0].get("response_summary") or "")
        triage = provider.explain_finding(
            title=str(finding.get("title") or ""),
            cwe_ids=list(finding.get("cwe_ids") or []),
            severity=str(finding.get("severity") or "MEDIUM"),
            path=loc.get("path") or loc.get("url"),
            start_line=loc.get("start_line"),
            excerpt=excerpt,
        )
        finding["triage"] = triage.model_dump(mode="json")
        if not finding.get("remediation"):
            finding["remediation"] = triage.remediation
        self.store.update_finding(finding)
        return triage.model_dump(mode="json")

    def verify_finding(self, finding_id: str, scope: dict[str, Any] | None = None) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")
        if not finding.get("benchmark_case_id"):
            cid = infer_case_id(finding)
            if cid:
                finding["benchmark_case_id"] = cid
        job = self.store.get_job(finding["job_id"])
        effective_scope = scope or (job["scope_json"] if job else {"lab_mode": True, "target_url": "testclient"})
        flask_client = None
        if str(effective_scope.get("target_url", "testclient")) == "testclient":
            flask_client = self._create_isolated_lab_client(finding["job_id"])
        result = verify_finding_in_lab(finding, scope=effective_scope, flask_client=flask_client)
        finding["status"] = result.status
        if result.evidence is not None:
            finding.setdefault("evidence", []).append(result.evidence.model_dump(mode="json"))
        self.store.update_finding(finding)
        self.store.append_event(
            make_event(
                job_id=finding["job_id"],
                stage="RED_TEAM",
                level="SUCCESS" if result.status == "CONFIRMED" else "INFO",
                finding_id=finding_id,
                message=result.summary,
            )
        )
        return result.model_dump(mode="json")

    def propose_patch(self, finding_id: str, *, previous_failure: str | None = None) -> dict[str, Any]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError(f"Unknown finding_id: {finding_id}")
        job = self.store.get_job(finding["job_id"])
        project = self.store.get_project(finding["project_id"])
        if job is None or project is None:
            raise KeyError("Associated job or project not found.")

        ws_source = self.repo_root if project["source_type"] == "local_lab" else Path(project["original_snapshot"])
        ws = self._get_or_create_workspace(
            job["job_id"],
            ws_source,
            existing_workspace_root=job.get("workspace_root"),
            existing_workspace_id=job.get("workspace_id"),
        )
        job["workspace_id"] = ws.workspace_id
        job["workspace_root"] = str(ws.workspace_root)
        self.store.save_job(job)

        if project["source_type"] == "local_lab":
            loc = finding.get("location") or {}
            p = str(loc.get("path") or "").replace("\\", "/")
            if p and not p.startswith("app/"):
                loc["path"] = f"app/target_lab/{p}"
                finding["location"] = loc
        if not finding.get("benchmark_case_id"):
            cid = infer_case_id(finding)
            if cid:
                finding["benchmark_case_id"] = cid

        attempt_no = len([p for p in self.store.list_patches(job["job_id"]) if p["finding_id"] == finding_id]) + 1
        patch = propose_patch_for_finding(
            finding=finding,
            workspace_root=ws.workspace_root,
            workspace_id=ws.workspace_id,
            attempt_no=attempt_no,
            previous_failure=previous_failure,
        )
        patch_dict = patch.model_dump(mode="json")
        self.store.save_patch(job["job_id"], patch_dict)
        self.store.append_event(
            make_event(
                job_id=job["job_id"],
                stage="BLUE_TEAM",
                level="INFO" if patch.status == "PROPOSED" else "WARNING",
                finding_id=finding_id,
                message=f"Blue-Team patch {patch.patch_id} generated (status={patch.status}).",
            )
        )
        return patch_dict

    def apply_patch(self, patch_id: str) -> dict[str, Any]:
        found = self.store.get_patch(patch_id)
        if found is None:
            raise KeyError(f"Unknown patch_id: {patch_id}")
        job_id, patch_dict = found
        finding = self.store.get_finding(patch_dict["finding_id"])
        job = self.store.get_job(job_id)
        project = self.store.get_project(job["project_id"]) if job else None
        if finding is None or job is None or project is None:
            raise KeyError("Associated finding/job/project missing.")

        ws_source = self.repo_root if project["source_type"] == "local_lab" else Path(project["original_snapshot"])
        ws = self._get_or_create_workspace(
            job_id,
            ws_source,
            existing_workspace_root=job.get("workspace_root"),
            existing_workspace_id=job.get("workspace_id"),
        )
        job["workspace_id"] = ws.workspace_id
        job["workspace_root"] = str(ws.workspace_root)
        self.store.save_job(job)

        ws.snapshot(f"pre-{patch_id[:8]}")
        allowed = set(patch_dict.get("changed_files") or [])
        ws.apply_diff(patch_dict["unified_diff"], allowed_files=allowed or None)
        patch_dict["status"] = "APPLIED"
        self.store.save_patch(job_id, patch_dict)
        finding["status"] = "PATCHED"
        self.store.update_finding(finding)
        self.store.append_event(
            make_event(
                job_id=job_id,
                stage="BLUE_TEAM",
                level="INFO",
                finding_id=finding["finding_id"],
                message=f"Patch {patch_id} applied to disposable workspace.",
            )
        )
        return patch_dict

    def reject_patch(self, patch_id: str) -> dict[str, Any]:
        found = self.store.get_patch(patch_id)
        if found is None:
            raise KeyError(f"Unknown patch_id: {patch_id}")
        job_id, patch_dict = found
        patch_dict["status"] = "REJECTED"
        self.store.save_patch(job_id, patch_dict)
        self.store.append_event(
            make_event(
                job_id=job_id,
                stage="BLUE_TEAM",
                level="WARNING",
                finding_id=patch_dict["finding_id"],
                message=f"Patch {patch_id} rejected by user review.",
            )
        )
        return patch_dict

    def regenerate_patch(self, patch_id: str) -> dict[str, Any]:
        found = self.store.get_patch(patch_id)
        if found is None:
            raise KeyError(f"Unknown patch_id: {patch_id}")
        _, patch_dict = found
        return self.propose_patch(
            patch_dict["finding_id"],
            previous_failure=f"User requested regeneration after patch {patch_id}.",
        )

    def verify_patch(self, patch_id: str) -> dict[str, Any]:
        found = self.store.get_patch(patch_id)
        if found is None:
            raise KeyError(f"Unknown patch_id: {patch_id}")
        job_id, patch_dict = found
        finding = self.store.get_finding(patch_dict["finding_id"])
        job = self.store.get_job(job_id)
        project = self.store.get_project(job["project_id"]) if job else None
        if finding is None or job is None or project is None:
            raise KeyError("Associated finding/job/project missing.")

        ws_source = self.repo_root if project["source_type"] == "local_lab" else Path(project["original_snapshot"])
        ws = self._get_or_create_workspace(
            job_id,
            ws_source,
            existing_workspace_root=job.get("workspace_root"),
            existing_workspace_id=job.get("workspace_id"),
        )
        cid = str(finding.get("benchmark_case_id") or infer_case_id(finding) or "")
        tc = LAB_TEST_CATALOG.get(cid)
        loc = finding.get("location") or {}

        ver = PatchVerifier().verify(
            ws.workspace_root,
            Patch(**patch_dict),
            security_test_name=tc.security_test_name if (tc and project["source_type"] == "local_lab") else None,
            analyzer_rule_id=finding.get("analyzer_rule_id"),
            original_start_line=loc.get("start_line"),
        )
        ver_dict = ver.model_dump(mode="json")
        self.store.save_verification(job_id, ver_dict)
        patch_dict["status"] = "VERIFIED" if ver.final_status == "VERIFIED" else "REJECTED"
        self.store.save_patch(job_id, patch_dict)
        if ver.final_status == "VERIFIED":
            finding["status"] = "VERIFIED"
            self.store.update_finding(finding)
        self.store.append_event(
            make_event(
                job_id=job_id,
                stage="VERIFY",
                level="SUCCESS" if ver.final_status == "VERIFIED" else "WARNING",
                finding_id=finding["finding_id"],
                message=f"Patch {patch_id} verification: {ver.final_status}.",
            )
        )
        return ver_dict

    def rollback_patch(self, patch_id: str) -> dict[str, Any]:
        found = self.store.get_patch(patch_id)
        if found is None:
            raise KeyError(f"Unknown patch_id: {patch_id}")
        job_id, patch_dict = found
        job = self.store.get_job(job_id)
        project = self.store.get_project(job["project_id"]) if job else None
        if job is None or project is None:
            raise ValueError(f"Associated job/project missing for job {job_id}.")

        ws_source = self.repo_root if project["source_type"] == "local_lab" else Path(project["original_snapshot"])
        if not job.get("workspace_root") and job_id not in self._workspaces:
            raise ValueError(f"No active workspace for job {job_id}.")
        ws = self._get_or_create_workspace(
            job_id,
            ws_source,
            existing_workspace_root=job.get("workspace_root"),
            existing_workspace_id=job.get("workspace_id"),
        )
        snap_id = ws.rollback("baseline")
        patch_dict["status"] = "ROLLED_BACK"
        self.store.save_patch(job_id, patch_dict)
        self.store.append_event(
            make_event(
                job_id=job_id,
                stage="VERIFY",
                level="WARNING",
                finding_id=patch_dict["finding_id"],
                message=f"Workspace rolled back to '{snap_id}' for patch {patch_id}.",
            )
        )
        return {"patch_id": patch_id, "status": "ROLLED_BACK", "snapshot": snap_id}

    def _check_lab_db_health(self) -> dict[str, Any]:
        lab_db = LabConfig.from_env().db_path
        if not lab_db.is_file():
            return {"status": "missing", "connected": False, "path": str(lab_db)}
        try:
            conn = get_connection(lab_db)
            try:
                conn.execute("SELECT 1").fetchone()
                tables = {
                    r["name"]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                }
                required = {"users", "items", "comments", "notes"}
                missing = sorted(required - tables)
                return {
                    "status": "ok" if not missing else "degraded",
                    "connected": True,
                    "path": str(lab_db),
                    "missing_tables": missing,
                }
            finally:
                conn.close()
        except Exception as exc:
            return {
                "status": "error",
                "connected": False,
                "path": str(lab_db),
                "error": f"{type(exc).__name__}: {exc}",
            }

    def health_status(self) -> dict[str, Any]:
        semgrep = SemgrepAdapter().health_check()
        bandit = BanditAdapter().health_check()
        db_health = self.store.check_health()
        lab_db_health = self._check_lab_db_health()
        selected_prov = os.environ.get("PATCHZERO_LLM_PROVIDER", "mock").strip().lower() or "mock"
        fallback_prov = os.environ.get("PATCHZERO_LLM_FALLBACK_PROVIDER", "none").strip().lower() or "none"
        groq_key_set = bool(resolve_provider_settings("groq")["api_key"])
        gemini_key_set = bool(resolve_provider_settings("gemini")["api_key"])
        generic_key_set = bool(os.environ.get("PATCHZERO_LLM_API_KEY", "").strip())
        api_key_set = (
            groq_key_set
            if selected_prov == "groq"
            else gemini_key_set
            if selected_prov == "gemini"
            else generic_key_set
        )
        try:
            llm = get_llm_provider()
            llm_info: dict[str, Any] = {
                "provider": llm.provider_name,
                "model": llm.model_name,
                "fallback_provider": fallback_prov,
                "api_key_configured": api_key_set,
                "keys_in_env": {
                    "groq": groq_key_set,
                    "gemini": gemini_key_set,
                    "openai_compatible": generic_key_set,
                },
                "status": "ready",
            }
        except LLMProviderError as exc:
            llm_info = {
                "provider": selected_prov,
                "model": os.environ.get("PATCHZERO_LLM_MODEL", "gpt-4o-mini"),
                "fallback_provider": fallback_prov,
                "api_key_configured": api_key_set,
                "keys_in_env": {
                    "groq": groq_key_set,
                    "gemini": gemini_key_set,
                    "openai_compatible": generic_key_set,
                },
                "status": "misconfigured",
                "error": str(exc),
            }
        return {
            "status": "ready" if db_health.get("status") == "ok" else "degraded",
            "db": db_health,
            "lab_db": lab_db_health,
            "analyzers": {
                "semgrep": {"available": semgrep.available, "version": semgrep.version},
                "bandit": {"available": bandit.available, "version": bandit.version},
                "web_dast": {"available": True, "version": "1.0"},
            },
            "llm": llm_info,
        }
