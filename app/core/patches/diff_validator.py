"""Unified diff parser, security validator, and pure-Python applier (Spec Sec 9.2)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re

from app.core.patches.schema import DiffValidationResult


_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SUSPICIOUS_ADDED_RE = re.compile(
    r"(?i)(?:os\.system\s*\(|shell\s*=\s*True|"
    r"(?:API_KEY|SECRET_KEY|PASSWORD|AUTH_TOKEN)\s*=\s*[\"'][^\"']+[\"'])"
)
_PROTECTED_NAMES = {".env", ".git", "lab.db", "pyproject.toml"}


class DiffValidationError(ValueError):
    """Raised when a proposed unified diff violates scope, safety, or format rules."""


class DiffApplicationError(RuntimeError):
    """Raised when a validated unified diff cannot be cleanly applied to target files."""


@dataclass
class _Hunk:
    old_start: int | None
    old_count: int
    new_start: int | None
    new_count: int
    lines: list[str]


@dataclass
class _FilePatch:
    old_path: str
    new_path: str
    hunks: list[_Hunk]


def _normalize_diff_path(raw_path: str) -> str:
    cleaned = raw_path.strip().split("\t", 1)[0]
    if cleaned.startswith("a/") or cleaned.startswith("b/"):
        cleaned = cleaned[2:]
    return cleaned.replace("\\", "/")


def _validate_relative_path(rel_path: str) -> None:
    if not rel_path or rel_path == "/dev/null":
        raise DiffValidationError("Diff cannot create/delete files or use empty paths.")
    if "\x00" in rel_path:
        raise DiffValidationError("Null byte in diff path.")
    if rel_path.startswith("/") or re.match(r"^[A-Za-z]:", rel_path):
        raise DiffValidationError(f"Absolute path not allowed in diff: {rel_path}")
    posix = PurePosixPath(rel_path)
    if ".." in posix.parts:
        raise DiffValidationError(f"Path traversal ('..') not allowed in diff: {rel_path}")
    for part in posix.parts:
        if part in _PROTECTED_NAMES:
            raise DiffValidationError(f"Protected path cannot be modified by patch: {rel_path}")


def _parse_unified_diff(unified_diff: str) -> list[_FilePatch]:
    if not unified_diff or not unified_diff.strip():
        raise DiffValidationError("Unified diff is empty.")

    lines = unified_diff.splitlines()
    file_patches: list[_FilePatch] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if line.startswith("diff --git ") or line.startswith("index "):
            idx += 1
            continue
        if not line.startswith("--- "):
            idx += 1
            continue

        if idx + 1 >= len(lines) or not lines[idx + 1].startswith("+++ "):
            raise DiffValidationError("Malformed unified diff header: missing '+++ ' line.")

        old_path = _normalize_diff_path(lines[idx][4:])
        new_path = _normalize_diff_path(lines[idx + 1][4:])
        _validate_relative_path(old_path)
        _validate_relative_path(new_path)
        if old_path != new_path:
            raise DiffValidationError(f"File rename not permitted in patch: {old_path} -> {new_path}")

        idx += 2
        hunks: list[_Hunk] = []
        while idx < len(lines) and not lines[idx].startswith("--- "):
            if lines[idx].startswith("diff --git "):
                break
            if lines[idx].startswith("@@"):
                header_line = lines[idx].strip()
                match = _HUNK_HEADER_RE.match(header_line)
                if match:
                    old_start: int | None = int(match.group(1))
                    old_count = int(match.group(2) or "1")
                    new_start: int | None = int(match.group(3))
                    new_count = int(match.group(4) or "1")
                elif header_line == "@@" or (header_line.startswith("@@") and header_line.endswith("@@")):
                    old_start = None
                    old_count = 0
                    new_start = None
                    new_count = 0
                else:
                    raise DiffValidationError(f"Malformed hunk header: {lines[idx]}")
                idx += 1
                hunk_lines: list[str] = []
                while idx < len(lines):
                    cur = lines[idx]
                    if cur.startswith(("@@", "--- ", "diff --git ")):
                        break
                    if cur.startswith("\\ No newline at end of file"):
                        idx += 1
                        continue
                    if cur == "" and (idx + 1 >= len(lines) or lines[idx + 1].startswith(("@@", "--- ", "diff --git "))):
                        idx += 1
                        continue
                    if not cur.startswith((" ", "+", "-")):
                        raise DiffValidationError(f"Unexpected diff line prefix: {cur!r}")
                    hunk_lines.append(cur)
                    idx += 1
                if not hunk_lines:
                    raise DiffValidationError(f"Empty hunk in diff for {new_path}")
                hunks.append(_Hunk(old_start, old_count, new_start, new_count, hunk_lines))
            else:
                idx += 1

        if not hunks:
            raise DiffValidationError(f"No hunks found for file: {new_path}")
        file_patches.append(_FilePatch(old_path=old_path, new_path=new_path, hunks=hunks))

    if not file_patches:
        raise DiffValidationError("No valid file patches found in unified diff.")
    return file_patches


def validate_unified_diff(
    unified_diff: str,
    *,
    allowed_files: set[str] | None = None,
    max_files: int = 5,
    max_changed_lines: int = 200,
) -> DiffValidationResult:
    """Validate unified diff structure, path safety, scope, and patch quality."""
    try:
        file_patches = _parse_unified_diff(unified_diff)
    except DiffValidationError as exc:
        return DiffValidationResult(valid=False, reason=str(exc))

    changed_files = [fp.new_path for fp in file_patches]
    if len(changed_files) > max_files:
        return DiffValidationResult(
            valid=False,
            reason=f"Patch touches {len(changed_files)} files (max {max_files}).",
            changed_files=changed_files,
        )

    if allowed_files is not None:
        normalized_allowed = {p.replace("\\", "/") for p in allowed_files}
        disallowed = [p for p in changed_files if p not in normalized_allowed]
        if disallowed:
            return DiffValidationResult(
                valid=False,
                reason=f"Patch touches out-of-scope file(s): {', '.join(disallowed)}",
                changed_files=changed_files,
            )

    added = 0
    removed = 0
    for fp in file_patches:
        for hunk in fp.hunks:
            for raw_line in hunk.lines:
                if raw_line.startswith("+"):
                    added += 1
                    content = raw_line[1:]
                    if _SUSPICIOUS_ADDED_RE.search(content):
                        return DiffValidationResult(
                            valid=False,
                            reason="Patch introduces a suspicious secret or shell execution pattern.",
                            changed_files=changed_files,
                            added_lines=added,
                            removed_lines=removed,
                        )
                elif raw_line.startswith("-"):
                    removed += 1

    if added + removed > max_changed_lines:
        return DiffValidationResult(
            valid=False,
            reason=f"Patch changes {added + removed} lines (max {max_changed_lines}).",
            changed_files=changed_files,
            added_lines=added,
            removed_lines=removed,
        )

    return DiffValidationResult(
        valid=True,
        changed_files=changed_files,
        added_lines=added,
        removed_lines=removed,
    )


def _find_unique_hunk_start(
    original_lines: list[str],
    expected_old: list[str],
    cursor: int,
) -> int | None:
    """Locate a unique exact match for a hunk's context/deleted lines from cursor onward."""
    if not expected_old:
        return None
    n = len(expected_old)
    matches = [
        pos
        for pos in range(cursor, len(original_lines) - n + 1)
        if original_lines[pos : pos + n] == expected_old
    ]
    return matches[0] if len(matches) == 1 else None


def _apply_hunks_to_lines(original_lines: list[str], hunks: list[_Hunk], rel_path: str) -> list[str]:
    result: list[str] = []
    cursor = 0
    for hunk in hunks:
        expected_old = [line[1:] for line in hunk.lines if line[0] in (" ", "-")]
        if hunk.old_start is None:
            matched_idx = _find_unique_hunk_start(original_lines, expected_old, cursor)
            if matched_idx is None:
                raise DiffApplicationError(
                    f"Context mismatch in {rel_path}: could not uniquely locate hunk without line numbers."
                )
            target_idx = matched_idx
        else:
            target_idx = max(0, hunk.old_start - 1)
            if target_idx < cursor or target_idx > len(original_lines):
                matched_idx = _find_unique_hunk_start(original_lines, expected_old, cursor)
                if matched_idx is None:
                    raise DiffApplicationError(
                        f"Hunk start line {hunk.old_start} out of bounds for {rel_path}."
                    )
                target_idx = matched_idx
            elif expected_old and original_lines[target_idx : target_idx + len(expected_old)] != expected_old:
                matched_idx = _find_unique_hunk_start(original_lines, expected_old, cursor)
                if matched_idx is not None:
                    target_idx = matched_idx

        result.extend(original_lines[cursor:target_idx])
        idx = target_idx
        for raw_line in hunk.lines:
            tag = raw_line[0]
            text = raw_line[1:]
            if tag == " ":
                if idx >= len(original_lines) or original_lines[idx] != text:
                    raise DiffApplicationError(
                        f"Context mismatch in {rel_path} near line {idx + 1}."
                    )
                result.append(original_lines[idx])
                idx += 1
            elif tag == "-":
                if idx >= len(original_lines) or original_lines[idx] != text:
                    raise DiffApplicationError(
                        f"Delete mismatch in {rel_path} near line {idx + 1}."
                    )
                idx += 1
            elif tag == "+":
                result.append(text)
        cursor = idx
    result.extend(original_lines[cursor:])
    return result


def apply_unified_diff(
    workspace_root: Path,
    unified_diff: str,
    *,
    allowed_files: set[str] | None = None,
) -> list[str]:
    """Validate and atomically apply a unified diff inside workspace_root only."""
    validation = validate_unified_diff(unified_diff, allowed_files=allowed_files)
    if not validation.valid:
        raise DiffValidationError(validation.reason or "Invalid diff.")

    root = workspace_root.resolve()
    file_patches = _parse_unified_diff(unified_diff)
    staged_writes: list[tuple[Path, str]] = []

    for fp in file_patches:
        target = (root / fp.new_path).resolve()
        if not target.is_relative_to(root):
            raise DiffValidationError(f"Resolved path escapes workspace: {fp.new_path}")
        if target.is_symlink():
            raise DiffValidationError(f"Symlink target not allowed: {fp.new_path}")
        if not target.is_file():
            raise DiffApplicationError(f"Target file does not exist in workspace: {fp.new_path}")

        raw_text = target.read_text(encoding="utf-8")
        had_trailing_newline = raw_text.endswith("\n")
        original_lines = raw_text.splitlines()
        updated_lines = _apply_hunks_to_lines(original_lines, fp.hunks, fp.new_path)
        new_text = "\n".join(updated_lines) + ("\n" if had_trailing_newline else "")
        staged_writes.append((target, new_text))

    for target, new_text in staged_writes:
        target.write_text(new_text, encoding="utf-8")

    return validation.changed_files
