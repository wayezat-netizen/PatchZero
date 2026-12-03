"""V16 (CWE-916): Weak password storage using unsalted MD5."""

from __future__ import annotations

import hashlib


def hash_password(password: str) -> str:
    """Hash a plaintext password using unsalted MD5 (INTENTIONALLY WEAK FOR LAB V16)."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against the stored digest."""
    return hash_password(password) == stored_hash
