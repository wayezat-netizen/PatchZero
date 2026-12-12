"""Patch management package: schemas, diff validation, and disposable workspaces."""

from app.core.patches.diff_validator import (
    DiffApplicationError,
    DiffValidationError,
    apply_unified_diff,
    validate_unified_diff,
)
from app.core.patches.schema import DiffValidationResult, Patch, PatchStatus
from app.core.patches.workspace import PatchWorkspace, compute_tree_checksums

__all__ = [
    "DiffApplicationError",
    "DiffValidationError",
    "DiffValidationResult",
    "Patch",
    "PatchStatus",
    "PatchWorkspace",
    "apply_unified_diff",
    "compute_tree_checksums",
    "validate_unified_diff",
]
