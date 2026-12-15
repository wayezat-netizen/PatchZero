"""Unit tests for Member 3 LLM provider, scope guard, Planner, and Red-Team."""

from __future__ import annotations

import pytest

from app.agents.llm_provider import (
    FallbackLLMProvider,
    LLMProviderError,
    MockLLMProvider,
    OpenAICompatibleLLMProvider,
    get_llm_provider,
    resolve_provider_settings,
)
from app.agents.planner import infer_case_id, prioritize_findings
from app.agents.red_team import ScopeValidationError, validate_target_scope, verify_finding_in_lab
from app.target_lab.app import create_app


def test_mock_llm_provider_works_without_api_key() -> None:
    provider = get_llm_provider("mock")
    assert isinstance(provider, MockLLMProvider)
    triage = provider.explain_finding(
        title="SQL Injection",
        cwe_ids=["CWE-89"],
        severity="CRITICAL",
        path="app/target_lab/vulnerable_routes/auth_routes.py",
        start_line=72,
        excerpt="query = f\"SELECT ... '{username}'\"",
    )
    assert "CWE-89" in triage.explanation
    assert triage.remediation


def test_hosted_llm_provider_requires_api_key() -> None:
    with pytest.raises(LLMProviderError):
        OpenAICompatibleLLMProvider(api_key="")


def test_hosted_llm_provider_surfaces_http_error_details_and_response_format_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    class _FakeResponse:
        def __init__(self, status_code: int, payload: dict, text: str = "") -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = text or str(payload)
            self.ok = 200 <= status_code < 300

        def json(self) -> dict:
            return self._payload

    calls: list[dict] = []

    def _fake_post(url: str, headers: dict, json: dict, timeout: int):
        calls.append(json)
        if len(calls) == 1:
            return _FakeResponse(400, {"error": {"message": "response_format is not supported"}}, "response_format not supported")
        return _FakeResponse(200, {"choices": [{"message": {"content": '{"ok": true}'}}]})

    monkeypatch.setattr(requests, "post", _fake_post)
    provider = OpenAICompatibleLLMProvider(api_key="sk-test-secret-123", model_name="custom-model")
    res = provider.test_connection()
    assert res["status"] == "ok"
    assert "response_format" in calls[0]
    assert "response_format" not in calls[1]

    def _fake_err(url: str, headers: dict, json: dict, timeout: int):
        return _FakeResponse(401, {"error": {"message": "Incorrect API key provided: sk-test-secret-123"}})

    monkeypatch.setattr(requests, "post", _fake_err)
    with pytest.raises(LLMProviderError) as exc_info:
        provider.test_connection()
    assert "HTTP 401" in str(exc_info.value)
    assert "sk-test-secret-123" not in str(exc_info.value)

    # List-shaped error payload (e.g. Gemini REST error list) must still extract the message
    gem = OpenAICompatibleLLMProvider(
        api_key="AIza-secret-demo",
        model_name="gemini-2.5-flash",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        provider_label="gemini",
    )
    monkeypatch.setattr(
        requests,
        "post",
        lambda url, headers, json, timeout: _FakeResponse(
            404,
            [{"error": {"code": 404, "message": "Model not found for AIza-secret-demo"}}],
        ),
    )
    with pytest.raises(LLMProviderError) as gem_exc:
        gem.test_connection()
    assert "HTTP 404: Model not found" in str(gem_exc.value)
    assert "AIza-secret-demo" not in str(gem_exc.value)

    def _fake_get(url: str, headers: dict, timeout: int):
        return _FakeResponse(200, {"data": [{"id": "openai/gpt-oss-120b"}, {"id": "openai/gpt-oss-20b"}]})

    monkeypatch.setattr(requests, "get", _fake_get)
    assert provider.list_models() == ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]


def test_groq_and_gemini_env_presets_and_fallback_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATCHZERO_GROQ_API_KEY", "gsk_demo_key_123")
    monkeypatch.setenv("PATCHZERO_GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("PATCHZERO_GEMINI_API_KEY", "AIzaDemoGeminiKey123")
    monkeypatch.setenv("PATCHZERO_GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("PATCHZERO_LLM_PROVIDER", "groq")
    monkeypatch.setenv("PATCHZERO_LLM_FALLBACK_PROVIDER", "gemini")

    groq_cfg = resolve_provider_settings("groq")
    gemini_cfg = resolve_provider_settings("gemini")
    assert groq_cfg["api_key"] == "gsk_demo_key_123"
    assert groq_cfg["base_url"] == "https://api.groq.com/openai/v1"
    assert gemini_cfg["api_key"] == "AIzaDemoGeminiKey123"
    assert gemini_cfg["base_url"] == "https://generativelanguage.googleapis.com/v1beta/openai"

    provider = get_llm_provider()
    assert isinstance(provider, FallbackLLMProvider)
    assert provider.primary.provider_name == "groq"
    assert provider.fallback.provider_name == "gemini"

    # Simulate primary failure -> automatic fallback to MockLLMProvider
    class _AlwaysFailPrimary(MockLLMProvider):
        provider_name = "groq"

        def explain_finding(self, **kwargs):
            raise LLMProviderError("HTTP 429: Rate limit exceeded")

        def propose_patch(self, **kwargs):
            raise LLMProviderError("HTTP 429: Rate limit exceeded")

    fb = FallbackLLMProvider(_AlwaysFailPrimary(), MockLLMProvider())
    triage = fb.explain_finding(
        title="SQL Injection",
        cwe_ids=["CWE-89"],
        severity="CRITICAL",
        path="auth.py",
        start_line=10,
        excerpt="SELECT ...",
    )
    assert triage.provider == "mock"
    patch = fb.propose_patch(
        case_id="V01",
        title="SQLi",
        cwe_ids=["CWE-89"],
        allowed_file="app/target_lab/vulnerable_routes/auth_routes.py",
        file_content="",
        evidence_summary="",
    )
    assert patch.provider == "mock"


def test_scope_validation_blocks_unallowlisted_and_private_ips() -> None:
    assert validate_target_scope({"lab_mode": True, "target_url": "http://127.0.0.1:5001"}) == "http://127.0.0.1:5001"
    assert validate_target_scope({"lab_mode": True, "target_url": "testclient"}) == "testclient"

    with pytest.raises(ScopeValidationError):
        validate_target_scope({"lab_mode": False, "target_url": "https://example.com"})

    with pytest.raises(ScopeValidationError):
        validate_target_scope({"lab_mode": False, "target_url": "http://169.254.169.254/latest/meta-data", "authorized": True, "allowlisted_hosts": ["169.254.169.254"]})


def test_planner_prioritizes_by_severity_and_confidence() -> None:
    findings = [
        {"finding_id": "3", "severity": "LOW", "confidence": "HIGH"},
        {"finding_id": "1", "severity": "CRITICAL", "confidence": "MEDIUM"},
        {"finding_id": "2", "severity": "CRITICAL", "confidence": "HIGH"},
    ]
    ordered = prioritize_findings(findings)
    assert [f["finding_id"] for f in ordered] == ["2", "1", "3"]
    assert infer_case_id({"analyzer_rule_id": "patchzero.v01.sqli", "location": {}}) == "V01"


def test_red_team_confirms_lab_vulnerabilities_and_marks_unknown_inconclusive() -> None:
    app = create_app({"TESTING": True, "LAB_MODE": True})
    client = app.test_client()
    scope = {"lab_mode": True, "target_url": "testclient"}

    v01 = verify_finding_in_lab(
        {"finding_id": "f1", "benchmark_case_id": "V01"},
        scope=scope,
        flask_client=client,
    )
    assert v01.status == "CONFIRMED"
    assert v01.evidence is not None
    assert "[REDACTED]" in (v01.evidence.redacted_request or "")

    v03 = verify_finding_in_lab(
        {"finding_id": "f3", "benchmark_case_id": "V03"},
        scope=scope,
        flask_client=client,
    )
    assert v03.status == "CONFIRMED"

    for cid in ("V02", "V05", "V06", "V09", "V10", "V12", "V13", "V14", "V15"):
        res = verify_finding_in_lab(
            {"finding_id": f"f-{cid}", "benchmark_case_id": cid},
            scope=scope,
            flask_client=client,
        )
        assert res.status == "CONFIRMED", f"Expected {cid} confirmed, got {res}"

    unknown = verify_finding_in_lab(
        {"finding_id": "fx", "benchmark_case_id": "V99"},
        scope=scope,
        flask_client=client,
    )
    assert unknown.status == "INCONCLUSIVE"

    static_external = verify_finding_in_lab(
        {"finding_id": "f-js", "benchmark_case_id": None},
        scope={"lab_mode": False, "patch_static_candidates": True},
    )
    assert static_external.status == "INCONCLUSIVE"
    assert "runtime exploit proof unavailable" in static_external.summary.lower()
