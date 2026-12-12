"""Unit tests for bounded Website URL DAST scanner and scope enforcement."""

from __future__ import annotations

import pytest

from app.analyzers.web_dast import WebDastScanner, WebDastScopeError, validate_dast_url
from app.target_lab.app import create_app


def test_dast_scope_validation_blocks_unauth_and_private_ips() -> None:
    with pytest.raises(WebDastScopeError):
        validate_dast_url("https://example.com", authorized=False, lab_mode=False)

    with pytest.raises(WebDastScopeError):
        validate_dast_url("http://169.254.169.254/latest/meta-data", authorized=True, lab_mode=False)

    with pytest.raises(WebDastScopeError):
        validate_dast_url("http://10.0.0.5:8080", authorized=True, lab_mode=False)

    assert validate_dast_url("http://127.0.0.1:5001/", authorized=True, lab_mode=True) == "http://127.0.0.1:5001"
    assert validate_dast_url("https://example.com/", authorized=True, lab_mode=False) == "https://example.com"


def test_dast_passive_and_active_scans_against_lab_testclient() -> None:
    app = create_app({"TESTING": True, "LAB_MODE": True})
    client = app.test_client()
    scanner = WebDastScanner(max_pages=10, max_requests=25)

    passive = scanner.scan(
        target_url="http://127.0.0.1:5001",
        project_id="p-url",
        job_id="j-passive",
        authorized=True,
        lab_mode=True,
        active_mode=False,
        flask_client=client,
    )
    passive_rules = {f.analyzer_rule_id for f in passive.findings}
    assert "web_dast.missing-security-headers" in passive_rules
    assert "web_dast.insecure-cors" in passive_rules
    assert "web_dast.form-missing-csrf" in passive_rules
    assert "web_dast.reflected-xss" not in passive_rules

    active = scanner.scan(
        target_url="http://127.0.0.1:5001",
        project_id="p-url",
        job_id="j-active",
        authorized=True,
        lab_mode=True,
        active_mode=True,
        flask_client=client,
    )
    active_rules = {f.analyzer_rule_id for f in active.findings}
    assert "web_dast.reflected-xss" in active_rules
