"""Disposable patch workspace with immutable original verification & rollback (Spec Sec 9.1, 11.5)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import tempfile
from uuid import uuid4

from app.core.patches.diff_validator import apply_unified_diff


_IGNORED_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "artifacts", ".snapshots"}


def _ignore_copy(directory: str, entries: list[str]) -> set[str]:
    return {name for name in entries if name in _IGNORED_DIRS}


def compute_tree_checksums(root: Path) -> dict[str, str]:
    """Return relative_path -> SHA-256 hex digest for all source files under root."""
    resolved = root.resolve()
    checksums: dict[str, str] = {}
    for path in sorted(resolved.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(resolved)
        if any(part in _IGNORED_DIRS for part in rel.parts):
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        checksums[rel.as_posix()] = digest
    return checksums


class PatchWorkspace:
    """Manages an isolated disposable working copy, snapshots, and deterministic rollback."""

    def __init__(
        self,
        *,
        original_root: Path,
        workspace_root: Path,
        snapshot_dir: Path,
        workspace_id: str,
        owns_temp_root: bool = True,
    ) -> None:
        self.original_root = original_root.resolve()
        self.workspace_root = workspace_root.resolve()
        self.snapshot_dir = snapshot_dir.resolve()
        self.workspace_id = workspace_id
        self._owns_temp_root = owns_temp_root
        self._original_checksums = compute_tree_checksums(self.original_root)
        self._snapshots: list[str] = []

    @classmethod
    def create(
        cls,
        source_root: Path,
        *,
        workspace_parent: Path | None = None,
        workspace_id: str | None = None,
    ) -> "PatchWorkspace":
        resolved_source = source_root.resolve()
        if not resolved_source.is_dir():
            raise FileNotFoundError(f"Source directory does not exist: {resolved_source}")

        ws_id = workspace_id or f"ws-{uuid4().hex[:12]}"
        if workspace_parent is not None:
            base = workspace_parent.resolve() / ws_id
            base.mkdir(parents=True, exist_ok=True)
        else:
            base = Path(tempfile.mkdtemp(prefix=f"patchzero-{ws_id}-"))

        work_dir = base / "work"
        snap_dir = base / ".snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(resolved_source, work_dir, ignore=_ignore_copy, dirs_exist_ok=True)

        instance = cls(
            original_root=resolved_source,
            workspace_root=work_dir,
            snapshot_dir=snap_dir,
            workspace_id=ws_id,
            owns_temp_root=True,
        )
        instance.snapshot("baseline")
        return instance

    def verify_original_untouched(self) -> bool:
        """Confirm original repository checksums have not changed."""
        return compute_tree_checksums(self.original_root) == self._original_checksums

    def snapshot(self, label: str | None = None) -> str:
        """Save a point-in-time snapshot of the disposable working copy."""
        snap_id = label or f"snap-{len(self._snapshots) + 1}"
        target = self.snapshot_dir / snap_id
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(self.workspace_root, target, ignore=_ignore_copy)
        self._snapshots.append(snap_id)
        return snap_id

    def apply_diff(self, unified_diff: str, *, allowed_files: set[str] | None = None) -> list[str]:
        """Apply a validated unified diff to the disposable working copy only."""
        return apply_unified_diff(self.workspace_root, unified_diff, allowed_files=allowed_files)

    def rollback(self, snapshot_id: str | None = None) -> str:
        """Restore the disposable working copy to a prior snapshot."""
        snap_id = snapshot_id or (self._snapshots[-1] if self._snapshots else "baseline")
        snap_path = self.snapshot_dir / snap_id
        if not snap_path.is_dir():
            raise FileNotFoundError(f"Snapshot '{snap_id}' not found.")

        for item in list(self.workspace_root.iterdir()):
            if item.is_dir():
                shutil.rmtree(item)
            else:
                item.unlink()
        shutil.copytree(snap_path, self.workspace_root, dirs_exist_ok=True)
        return snap_id

    def cleanup(self) -> None:
        """Remove the temporary workspace directory tree."""
        if self._owns_temp_root and self.workspace_root.parent.exists():
            shutil.rmtree(self.workspace_root.parent, ignore_errors=True)
