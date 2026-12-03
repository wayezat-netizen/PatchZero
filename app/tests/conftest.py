"""Pytest configuration registering shared lab fixtures."""

from app.tests.fixtures.lab_fixtures import (  # noqa: F401
    admin_client,
    alice_client,
    client,
    lab_app,
    lab_paths,
)
