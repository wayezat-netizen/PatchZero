"""PatchZero intentionally vulnerable Flask/SQLite target lab package."""

from app.target_lab.app import create_app

__all__ = ["create_app"]
