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


def test_advisory_patch_generation_for_web_dast_findings() -> None:
    from app.agents.blue_team import propose_patch_for_finding
    from app.agents.llm_provider import MockLLMProvider

    rules_and_tokens = [
        ("web_dast.missing-security-headers", ["CWE-693"], "http://127.0.0.1:5001/", None, "X-Content-Type-Options"),
        ("web_dast.insecure-cookie-flags", ["CWE-614"], "http://127.0.0.1:5001/login", "Set-Cookie", "HttpOnly"),
        ("web_dast.form-missing-csrf", ["CWE-352"], "http://127.0.0.1:5001/login", None, "csrf_token"),
        ("web_dast.insecure-cors", ["CWE-942"], "http://127.0.0.1:5001/api/public-summary", "Origin", "allowlist"),
        ("web_dast.reflected-xss", ["CWE-79"], "http://127.0.0.1:5001/search", "q", "HTML-escape"),
        ("web_dast.open-redirect", ["CWE-601"], "http://127.0.0.1:5001/go", "next", "local relative paths"),
        ("web_dast.verbose-error-exposure", ["CWE-209"], "http://127.0.0.1:5001/item-lookup", None, "debug mode"),
    ]
    provider = MockLLMProvider()
    for rule_id, cwes, url, param, expected_token in rules_and_tokens:
        patch = propose_patch_for_finding(
            finding={
                "finding_id": f"f-{rule_id}",
                "title": rule_id,
                "cwe_ids": cwes,
                "language": "http",
                "analyzer": "web_dast",
                "analyzer_rule_id": rule_id,
                "location": {"url": url, "method": "GET", "parameter": param},
                "evidence": [{"response_summary": "test"}],
            },
            workspace_root=None,
            workspace_id="",
            llm=provider,
        )
        assert patch.advisory_only is True
        assert patch.status == "NEEDS_HUMAN"
        assert "--- a/" not in patch.unified_diff
        assert "+++ b/" not in patch.unified_diff
        assert expected_token in patch.unified_diff
        assert patch.changed_files == []


def test_dast_http_error_messages_include_user_friendly_fix_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests
    from app.analyzers.web_dast import format_dast_http_error

    ssl_err, ssl_guide = format_dast_http_error(requests.exceptions.SSLError("bad cert"), "https://demo.testfire.net/")
    assert "SSLError" in ssl_err
    assert "http://demo.testfire.net/" in ssl_guide

    to_err, to_guide = format_dast_http_error(requests.exceptions.ConnectTimeout("timed out"), "http://testphp.vulnweb.com/")
    assert "ConnectTimeout" in to_err
    assert "127.0.0.1:5001" in to_guide

    conn_err, conn_guide = format_dast_http_error(requests.exceptions.ConnectionError("refused"), "http://127.0.0.1:5001/")
    assert "ConnectionError" in conn_err
    assert "app.target_lab.app" in conn_guide

    # Verify scanner surfaces SSLError into stopped_reason + error_guidance
    def _raise_ssl(*args, **kwargs):
        raise requests.exceptions.SSLError("certificate verify failed")

    monkeypatch.setattr(requests.Session, "get", _raise_ssl)
    report = WebDastScanner().scan(
        target_url="https://demo.testfire.net/",
        project_id="p-ssl",
        job_id="j-ssl",
        authorized=True,
        lab_mode=False,
        active_mode=False,
    )
    assert report.discovered_urls == []
    assert report.stopped_reason and "SSLError" in report.stopped_reason
    assert report.error_guidance and "http://demo.testfire.net/" in report.error_guidance
