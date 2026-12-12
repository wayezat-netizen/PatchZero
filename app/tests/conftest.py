"""Pytest configuration registering shared lab fixtures."""

import pytest

from app.tests.fixtures.lab_fixtures import (  # noqa: F401
    admin_client,
    alice_client,
    client,
    lab_app,
    lab_paths,
)


@pytest.fixture(autouse=True)
def _default_mock_llm_for_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep test runs deterministic offline even when local .env enables hosted LLMs."""
    monkeypatch.setenv("PATCHZERO_LLM_PROVIDER", "mock")
    monkeypatch.setenv("PATCHZERO_LLM_FALLBACK_PROVIDER", "none")
