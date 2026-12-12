"""Safe project intake, archive validation, and immutable snapshot creation (Spec Sec 3.1, 8.3, 14.4)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import ipaddress
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
from typing import Any, Literal
from urllib.parse import urlparse
from uuid import uuid4
import zipfile

from pydantic import BaseModel, Field

from app.core.patches.workspace import compute_tree_checksums
from app.core.profiler.project_profiler import profile_project


MAX_ARCHIVE_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_FILES_IN_ARCHIVE = 5000
_GITHUB_REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_IGNORED_COPY = {".git", ".venv", "__pycache__", ".pytest_cache", "artifacts"}


class IntakeError(ValueError):
    """Structured intake validation error mapped to HTTP status codes."""

    def __init__(self, message: str, *, code: str = "INVALID_INPUT", status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class ProjectRecord(BaseModel):
    """Canonical Project entity aligned with Spec Sec 11.4."""

    project_id: str = Field(default_factory=lambda: f"proj-{uuid4().hex[:12]}")
    name: str
    source_type: Literal["zip", "files", "local_lab", "github", "website_url"]
    source_ref_redacted: str
    original_snapshot: str
    snapshot_checksum_count: int = 0
    partial_analysis: bool = False
    profile_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _validate_archive_member_path(member_name: str) -> PurePosixPath:
    if "\x00" in member_name:
        raise IntakeError("Archive entry contains null byte.", code="PATH_TRAVERSAL", status_code=400)
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise IntakeError(f"Absolute path rejected in archive: {member_name}", code="PATH_TRAVERSAL", status_code=400)
    posix = PurePosixPath(normalized)
    if ".." in posix.parts:
        raise IntakeError(f"Path traversal ('..') rejected in archive: {member_name}", code="PATH_TRAVERSAL", status_code=400)
    return posix


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return stat.S_ISLNK(mode)


def create_project_from_zip(
    *,
    name: str,
    zip_bytes: bytes,
    artifacts_root: Path,
    filename: str = "upload.zip",
) -> ProjectRecord:
    """Validate and extract a ZIP archive into an immutable original snapshot."""
    if len(zip_bytes) > MAX_ARCHIVE_BYTES:
        raise IntakeError(
            f"Archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit.",
            code="PAYLOAD_TOO_LARGE",
            status_code=413,
        )

    project_id = f"proj-{uuid4().hex[:12]}"
    snapshot_dir = (artifacts_root / "projects" / project_id / "original").resolve()
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_FILES_IN_ARCHIVE:
                raise IntakeError("Archive contains too many entries.", code="PAYLOAD_TOO_LARGE", status_code=413)

            total_size = 0
            for info in infos:
                if _is_zip_symlink(info):
                    raise IntakeError(
                        f"Symlink entry rejected in archive: {info.filename}",
                        code="UNSAFE_ARCHIVE",
                        status_code=400,
                    )
                posix = _validate_archive_member_path(info.filename)
                if info.is_dir():
                    continue
                total_size += info.file_size
                if total_size > MAX_EXTRACTED_BYTES:
                    raise IntakeError(
                        "Extracted archive size exceeds safety limit.",
                        code="PAYLOAD_TOO_LARGE",
                        status_code=413,
                    )
                target = (snapshot_dir / posix.as_posix()).resolve()
                if not target.is_relative_to(snapshot_dir):
                    raise IntakeError("Archive member escapes snapshot root.", code="PATH_TRAVERSAL", status_code=400)
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
    except zipfile.BadZipFile as exc:
        shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
        raise IntakeError("Uploaded file is not a valid ZIP archive.", code="INVALID_ZIP", status_code=400) from exc
    except Exception:
        shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
        raise

    profile = profile_project(snapshot_dir)
    checksums = compute_tree_checksums(snapshot_dir)
    return ProjectRecord(
        project_id=project_id,
        name=name.strip() or filename,
        source_type="zip",
        source_ref_redacted=filename,
        original_snapshot=str(snapshot_dir),
        snapshot_checksum_count=len(checksums),
        partial_analysis=False,
        profile_json=profile.to_dict(),
    )


def create_project_from_files(
    *,
    name: str,
    files: list[tuple[str, bytes]],
    artifacts_root: Path,
) -> ProjectRecord:
    """Ingest individual uploaded code files (marked as partial analysis)."""
    if not files:
        raise IntakeError("At least one file is required.", code="INVALID_INPUT", status_code=400)

    project_id = f"proj-{uuid4().hex[:12]}"
    snapshot_dir = (artifacts_root / "projects" / project_id / "original").resolve()
    snapshot_dir.mkdir(parents=True, exist_ok=True)

    total_bytes = 0
    for raw_name, content in files:
        posix = _validate_archive_member_path(raw_name)
        total_bytes += len(content)
        if total_bytes > MAX_EXTRACTED_BYTES:
            shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
            raise IntakeError("Uploaded files exceed size limit.", code="PAYLOAD_TOO_LARGE", status_code=413)
        target = (snapshot_dir / posix.as_posix()).resolve()
        if not target.is_relative_to(snapshot_dir):
            shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
            raise IntakeError("Filename escapes snapshot directory.", code="PATH_TRAVERSAL", status_code=400)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    profile = profile_project(snapshot_dir)
    checksums = compute_tree_checksums(snapshot_dir)
    return ProjectRecord(
        project_id=project_id,
        name=name.strip() or "Selected Files",
        source_type="files",
        source_ref_redacted=f"{len(files)} uploaded file(s)",
        original_snapshot=str(snapshot_dir),
        snapshot_checksum_count=len(checksums),
        partial_analysis=True,
        profile_json=profile.to_dict(),
    )


def create_project_from_local_lab(
    *,
    name: str,
    lab_source_root: Path,
    artifacts_root: Path,
) -> ProjectRecord:
    """Snapshot the local Target Lab into an immutable project workspace."""
    resolved = lab_source_root.resolve()
    if not resolved.is_dir():
        raise IntakeError(f"Lab directory not found: {resolved}", code="NOT_FOUND", status_code=404)

    project_id = f"proj-{uuid4().hex[:12]}"
    snapshot_dir = (artifacts_root / "projects" / project_id / "original").resolve()
    shutil.copytree(
        resolved,
        snapshot_dir,
        ignore=lambda _d, entries: {e for e in entries if e in _IGNORED_COPY},
        dirs_exist_ok=True,
    )
    profile = profile_project(snapshot_dir)
    checksums = compute_tree_checksums(snapshot_dir)
    return ProjectRecord(
        project_id=project_id,
        name=name.strip() or "PatchZero Target Lab",
        source_type="local_lab",
        source_ref_redacted="local://app/target_lab",
        original_snapshot=str(snapshot_dir),
        snapshot_checksum_count=len(checksums),
        partial_analysis=False,
        profile_json=profile.to_dict(),
    )


def create_project_from_github(
    *,
    name: str,
    repo_url: str,
    artifacts_root: Path,
    timeout_seconds: int = 30,
) -> ProjectRecord:
    """Shallow-clone a public GitHub repository into an immutable snapshot."""
    cleaned_url = repo_url.strip()
    match = _GITHUB_REPO_RE.match(cleaned_url)
    if not match:
        raise IntakeError(
            "Only public https://github.com/<owner>/<repo> URLs are supported without credentials.",
            code="INVALID_URL",
            status_code=400,
        )

    owner, repo = match.group(1), match.group(2)
    project_id = f"proj-{uuid4().hex[:12]}"
    snapshot_dir = (artifacts_root / "projects" / project_id / "original").resolve()
    snapshot_dir.parent.mkdir(parents=True, exist_ok=True)

    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", f"https://github.com/{owner}/{repo}.git", str(snapshot_dir)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
        raise IntakeError(f"GitHub clone failed: {type(exc).__name__}", code="CLONE_FAILED", status_code=400) from exc

    if proc.returncode != 0:
        shutil.rmtree(snapshot_dir.parent, ignore_errors=True)
        raise IntakeError("GitHub clone failed (check repository visibility/network).", code="CLONE_FAILED", status_code=400)

    git_dir = snapshot_dir / ".git"
    if git_dir.exists():
        shutil.rmtree(git_dir, ignore_errors=True)

    profile = profile_project(snapshot_dir)
    checksums = compute_tree_checksums(snapshot_dir)
    return ProjectRecord(
        project_id=project_id,
        name=name.strip() or f"{owner}/{repo}",
        source_type="github",
        source_ref_redacted=f"https://github.com/{owner}/{repo}",
        original_snapshot=str(snapshot_dir),
        snapshot_checksum_count=len(checksums),
        partial_analysis=False,
        profile_json=profile.to_dict(),
    )


def create_project_from_url(
    *,
    name: str,
    target_url: str,
    authorized: bool,
    lab_mode: bool = False,
    artifacts_root: Path,
) -> ProjectRecord:
    """Register an explicitly authorized website URL for black-box assessment."""
    if not authorized:
        raise IntakeError(
            "Explicit ownership/authorization confirmation is required for URL targets.",
            code="AUTHORIZATION_REQUIRED",
            status_code=403,
        )
    parsed = urlparse(target_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise IntakeError("Invalid HTTP/HTTPS target URL.", code="INVALID_URL", status_code=400)

    host = parsed.hostname.lower()
    if not (lab_mode and host in {"127.0.0.1", "localhost"}):
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
            raise IntakeError(
                f"Blocked private/loopback/metadata IP target: {host}",
                code="SCOPE_BLOCKED",
                status_code=403,
            )

    project_id = f"proj-{uuid4().hex[:12]}"
    snapshot_dir = (artifacts_root / "projects" / project_id / "original").resolve()
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    return ProjectRecord(
        project_id=project_id,
        name=name.strip() or host,
        source_type="website_url",
        source_ref_redacted=f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
        original_snapshot=str(snapshot_dir),
        snapshot_checksum_count=0,
        partial_analysis=True,
        profile_json={
            "root": target_url.strip(),
            "file_count": 0,
            "source_file_count": 0,
            "languages": {},
            "frameworks": [],
            "note": "Black-box URL target; server source code is not inspected.",
        },
    )
