"""SQLite metadata store for Projects, ScanJobs, Findings, Patches, Verifications, and Events (Spec Sec 11.4-11.5)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator


def resolve_storage_paths(
    repo_root: Path,
    *,
    artifacts_root: Path | None = None,
    db_path: Path | None = None,
) -> tuple[Path, Path]:
    """Resolve artifacts directory and PatchZero SQLite DB path consistently from repo_root."""
    raw_art = artifacts_root or os.environ.get("PATCHZERO_ARTIFACTS_DIR") or "artifacts"
    art_candidate = Path(raw_art)
    resolved_art = (art_candidate if art_candidate.is_absolute() else (repo_root / art_candidate)).resolve()

    raw_db = db_path or os.environ.get("PATCHZERO_DB_PATH")
    if raw_db is None or str(raw_db).strip() == "":
        resolved_db = (resolved_art / "patchzero.db").resolve()
    else:
        db_candidate = Path(raw_db)
        resolved_db = (db_candidate if db_candidate.is_absolute() else (repo_root / db_candidate)).resolve()
    return resolved_art, resolved_db


class PatchZeroStore:
    """Thread-safe SQLite persistence layer for PatchZero."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._session() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    source_ref_redacted TEXT NOT NULL,
                    original_snapshot TEXT NOT NULL,
                    snapshot_checksum_count INTEGER DEFAULT 0,
                    partial_analysis INTEGER DEFAULT 0,
                    profile_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress INTEGER DEFAULT 0,
                    scope_json TEXT NOT NULL,
                    coverage_json TEXT DEFAULT '{}',
                    analyzer_runs_json TEXT DEFAULT '[]',
                    workspace_id TEXT,
                    workspace_root TEXT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    error_code TEXT,
                    error_message TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    status TEXT NOT NULL,
                    language TEXT,
                    cwe_ids_json TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS patches (
                    patch_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempt_no INTEGER DEFAULT 1,
                    data_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verifications (
                    verification_id TEXT PRIMARY KEY,
                    patch_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    final_status TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    finding_id TEXT,
                    metadata_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scan_jobs_project_id ON scan_jobs(project_id);
                CREATE INDEX IF NOT EXISTS idx_findings_job_id ON findings(job_id);
                CREATE INDEX IF NOT EXISTS idx_patches_job_id ON patches(job_id);
                CREATE INDEX IF NOT EXISTS idx_verifications_job_id ON verifications(job_id);
                CREATE INDEX IF NOT EXISTS idx_events_job_id_seq ON events(job_id, seq);
                """
            )

    def check_health(self) -> dict[str, Any]:
        """Verify live SQLite connectivity and schema readiness."""
        required_tables = {"projects", "scan_jobs", "findings", "patches", "verifications", "events"}
        try:
            with self._session() as conn:
                conn.execute("SELECT 1").fetchone()
                rows = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
                present = {r["name"] for r in rows}
                missing = sorted(required_tables - present)
                counts = {
                    table: int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                    for table in sorted(required_tables & present)
                }
            return {
                "status": "ok" if not missing else "degraded",
                "connected": True,
                "path": str(self.db_path),
                "missing_tables": missing,
                "counts": counts,
            }
        except Exception as exc:
            return {
                "status": "error",
                "connected": False,
                "path": str(self.db_path),
                "error": f"{type(exc).__name__}: {exc}",
            }

    def save_project(self, project: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO projects
                (project_id, name, source_type, source_ref_redacted, original_snapshot,
                 snapshot_checksum_count, partial_analysis, profile_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project["project_id"],
                    project["name"],
                    project["source_type"],
                    project["source_ref_redacted"],
                    project["original_snapshot"],
                    int(project.get("snapshot_checksum_count", 0)),
                    1 if project.get("partial_analysis") else 0,
                    json.dumps(project.get("profile_json") or {}),
                    str(project.get("created_at") or datetime.now(timezone.utc).isoformat()),
                ),
            )

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["partial_analysis"] = bool(d["partial_analysis"])
        d["profile_json"] = json.loads(d["profile_json"])
        return d

    def list_projects(self) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["partial_analysis"] = bool(d["partial_analysis"])
            d["profile_json"] = json.loads(d["profile_json"])
            out.append(d)
        return out

    def save_job(self, job: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_jobs
                (job_id, project_id, mode, status, progress, scope_json, coverage_json,
                 analyzer_runs_json, workspace_id, workspace_root, started_at, finished_at,
                 error_code, error_message)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job["job_id"],
                    job["project_id"],
                    job["mode"],
                    job["status"],
                    int(job.get("progress", 0)),
                    json.dumps(job.get("scope_json") or {}),
                    json.dumps(job.get("coverage_json") or {}),
                    json.dumps(job.get("analyzer_runs_json") or []),
                    job.get("workspace_id"),
                    job.get("workspace_root"),
                    job["started_at"],
                    job.get("finished_at"),
                    job.get("error_code"),
                    job.get("error_message"),
                ),
            )

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            return None
        return self._decode_job(row)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute("SELECT * FROM scan_jobs ORDER BY started_at DESC").fetchall()
        return [self._decode_job(r) for r in rows]

    @staticmethod
    def _decode_job(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["scope_json"] = json.loads(d["scope_json"])
        d["coverage_json"] = json.loads(d["coverage_json"])
        d["analyzer_runs_json"] = json.loads(d["analyzer_runs_json"])
        return d

    def save_findings(self, job_id: str, findings: list[dict[str, Any]]) -> None:
        with self._session() as conn:
            conn.execute("DELETE FROM findings WHERE job_id = ?", (job_id,))
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings
                    (finding_id, project_id, job_id, severity, confidence, status,
                     language, cwe_ids_json, data_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f["finding_id"],
                        f.get("project_id", "local"),
                        job_id,
                        f.get("severity", "MEDIUM"),
                        f.get("confidence", "MEDIUM"),
                        f.get("status", "CANDIDATE"),
                        f.get("language"),
                        json.dumps(f.get("cwe_ids") or []),
                        json.dumps(f, default=str),
                        str(f.get("created_at") or datetime.now(timezone.utc).isoformat()),
                    ),
                )

    def get_findings(
        self,
        job_id: str,
        *,
        severity: str | None = None,
        status: str | None = None,
        language: str | None = None,
        cwe: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT data_json FROM findings WHERE job_id = ?",
                (job_id,),
            ).fetchall()
        items = [json.loads(r["data_json"]) for r in rows]
        if severity:
            items = [f for f in items if str(f.get("severity", "")).upper() == severity.upper()]
        if status:
            items = [f for f in items if str(f.get("status", "")).upper() == status.upper()]
        if language:
            items = [f for f in items if str(f.get("language") or "").lower() == language.lower()]
        if cwe:
            items = [f for f in items if cwe.upper() in [c.upper() for c in (f.get("cwe_ids") or [])]]
        return items

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute("SELECT data_json FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        return json.loads(row["data_json"]) if row else None

    def update_finding(self, finding: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                "UPDATE findings SET status = ?, data_json = ? WHERE finding_id = ?",
                (
                    finding.get("status", "CANDIDATE"),
                    json.dumps(finding, default=str),
                    finding["finding_id"],
                ),
            )

    def save_patch(self, job_id: str, patch: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO patches
                (patch_id, finding_id, job_id, workspace_id, status, attempt_no, data_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    patch["patch_id"],
                    patch["finding_id"],
                    job_id,
                    patch.get("workspace_id", ""),
                    patch.get("status", "PROPOSED"),
                    int(patch.get("attempt_no", 1)),
                    json.dumps(patch, default=str),
                    str(patch.get("created_at") or datetime.now(timezone.utc).isoformat()),
                ),
            )

    def get_patch(self, patch_id: str) -> tuple[str, dict[str, Any]] | None:
        with self._session() as conn:
            row = conn.execute("SELECT job_id, data_json FROM patches WHERE patch_id = ?", (patch_id,)).fetchone()
        if row is None:
            return None
        return row["job_id"], json.loads(row["data_json"])

    def list_patches(self, job_id: str) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute("SELECT data_json FROM patches WHERE job_id = ? ORDER BY created_at ASC", (job_id,)).fetchall()
        return [json.loads(r["data_json"]) for r in rows]

    def save_verification(self, job_id: str, verification: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO verifications
                (verification_id, patch_id, job_id, final_status, data_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    verification["verification_id"],
                    verification["patch_id"],
                    job_id,
                    verification["final_status"],
                    json.dumps(verification, default=str),
                    str(verification.get("created_at") or datetime.now(timezone.utc).isoformat()),
                ),
            )

    def list_verifications(self, job_id: str) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute("SELECT data_json FROM verifications WHERE job_id = ? ORDER BY created_at ASC", (job_id,)).fetchall()
        return [json.loads(r["data_json"]) for r in rows]

    def append_event(self, event: dict[str, Any]) -> None:
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO events
                (event_id, job_id, stage, level, message, finding_id, metadata_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["job_id"],
                    event["stage"],
                    event["level"],
                    event["message"],
                    event.get("finding_id"),
                    json.dumps(event.get("metadata") or {}, default=str),
                    event["timestamp"],
                ),
            )

    def get_events(self, job_id: str, *, offset: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT event_id, job_id, stage, level, message, finding_id, metadata_json, timestamp
                FROM events WHERE job_id = ? ORDER BY seq ASC LIMIT ? OFFSET ?
                """,
                (job_id, limit, offset),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["metadata"] = json.loads(d.pop("metadata_json"))
            out.append(d)
        return out
