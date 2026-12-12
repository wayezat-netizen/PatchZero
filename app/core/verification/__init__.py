"""Independent verification package for PatchZero."""

from app.core.verification.schema import GateResult, TestSummary, Verification
from app.core.verification.verifier import PatchVerifier

__all__ = [
    "GateResult",
    "PatchVerifier",
    "TestSummary",
    "Verification",
]
