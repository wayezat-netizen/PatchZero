"""Integration tests for Member 3 LangGraph end-to-end verify, patch, and rollback."""

from __future__ import annotations

from pathlib import Path

from app.agents.graph import build_patchzero_graph
from app.agents.llm_provider import BlueTeamOutput, MockLLMProvider
from app.core.patches.workspace import PatchWorkspace
from app.target_lab.app import create_app


_REPO_ROOT = Path(__file__).resolve().parents[3]


class _FailingBlueTeamProvider(MockLLMProvider):
    """Test double that returns a syntax-valid but ineffective patch to test retry & rollback."""

    def propose_patch(
        self,
        *,
        case_id: str | None,
        title: str,
        cwe_ids: list[str],
        allowed_file: str,
        file_content: str,
        evidence_summary: str,
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        diff = """--- a/app/target_lab/templates/search.html
+++ b/app/target_lab/templates/search.html
@@ -8,7 +8,7 @@
   </form>
   {% if query %}
-    <p id="search-summary">Showing results for: {{ query | safe }}</p>
+    <p id="search-summary">Results for: {{ query | safe }}</p>
   {% endif %}
   <ul>
"""
        return BlueTeamOutput(
            unified_diff=diff,
            rationale="Deliberately ineffective patch for retry/rollback testing.",
            expected_security_property="None",
            confidence="LOW",
            needs_human=False,
        )


def test_langgraph_report_only_mode_does_not_patch() -> None:
    app = create_app({"TESTING": True, "LAB_MODE": True})
    graph = build_patchzero_graph(flask_client=app.test_client())
    result = graph.invoke(
        {
            "job_id": "test-report-only",
            "project_id": "lab",
            "mode": "REPORT_ONLY",
            "scope": {"lab_mode": True, "target_url": "testclient"},
            "findings": [
                {
                    "finding_id": "f-v01",
                    "title": "SQL Injection in Login",
                    "severity": "CRITICAL",
                    "confidence": "HIGH",
                    "cwe_ids": ["CWE-89"],
                    "location": {"path": "app/target_lab/vulnerable_routes/auth_routes.py", "start_line": 72},
                    "analyzer_rule_id": "patchzero.v01.sqli",
                    "evidence": [{"source_excerpt": "SELECT ..."}],
                }
            ],
        }
    )
    assert result["final_status"] == "REPORT_READY"
    assert len(result["patches"]) == 0
    assert result["findings"][0]["status"] == "CANDIDATE"
    assert "triage" in result["findings"][0]


def test_langgraph_assisted_fix_confirms_patches_and_verifies_v01_and_v03() -> None:
    ws = PatchWorkspace.create(_REPO_ROOT)
    try:
        app = create_app({"TESTING": True, "LAB_MODE": True})
        graph = build_patchzero_graph(workspace=ws, flask_client=app.test_client())
        result = graph.invoke(
            {
                "job_id": "test-assisted-fix",
                "project_id": "lab",
                "workspace_id": ws.workspace_id,
                "mode": "ASSISTED_FIX",
                "scope": {"lab_mode": True, "target_url": "testclient"},
                "findings": [
                    {
                        "finding_id": "f-v01",
                        "title": "SQL Injection in Login",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "cwe_ids": ["CWE-89"],
                        "location": {"path": "app/target_lab/vulnerable_routes/auth_routes.py", "start_line": 72},
                        "analyzer_rule_id": "patchzero.v01.sqli",
                        "evidence": [{"source_excerpt": "SELECT ..."}],
                    },
                    {
                        "finding_id": "f-v03",
                        "title": "Reflected XSS in Search",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "cwe_ids": ["CWE-79"],
                        "location": {"path": "app/target_lab/templates/search.html", "start_line": 10},
                        "analyzer_rule_id": "patchzero.v03.rxss",
                        "evidence": [{"source_excerpt": "{{ query | safe }}"}],
                    },
                ],
            }
        )
        assert result["final_status"] == "COMPLETED"
        assert ws.verify_original_untouched()
        statuses = {f["finding_id"]: f["status"] for f in result["findings"]}
        assert statuses["f-v01"] == "VERIFIED"
        assert statuses["f-v03"] == "VERIFIED"
        assert len(result["verifications"]) == 2
        assert all(v["final_status"] == "VERIFIED" for v in result["verifications"])
        assert all(v["reattack_status"] == "EXPLOIT_BLOCKED" for v in result["verifications"])
    finally:
        ws.cleanup()


def test_langgraph_bounded_retry_rollback_and_unresolved() -> None:
    ws = PatchWorkspace.create(_REPO_ROOT)
    try:
        app = create_app({"TESTING": True, "LAB_MODE": True})
        graph = build_patchzero_graph(
            workspace=ws,
            llm=_FailingBlueTeamProvider(),
            flask_client=app.test_client(),
        )
        result = graph.invoke(
            {
                "job_id": "test-retry-unresolved",
                "project_id": "lab",
                "workspace_id": ws.workspace_id,
                "mode": "ASSISTED_FIX",
                "max_patch_attempts": 2,
                "scope": {"lab_mode": True, "target_url": "testclient"},
                "findings": [
                    {
                        "finding_id": "f-v03-bad",
                        "title": "Reflected XSS in Search",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "cwe_ids": ["CWE-79"],
                        "location": {"path": "app/target_lab/templates/search.html", "start_line": 10},
                        "analyzer_rule_id": "patchzero.v03.rxss",
                        "evidence": [{"source_excerpt": "{{ query | safe }}"}],
                    }
                ],
            }
        )
        assert result["final_status"] == "COMPLETED"
        assert result["findings"][0]["status"] == "UNRESOLVED"
        # 1 initial proposal + 2 retries = 3 total proposals
        assert len(result["patches"]) == 3
        assert ws.verify_original_untouched()
        # Rolled back to original vulnerable template in workspace
        ws_search = (ws.workspace_root / "app/target_lab/templates/search.html").read_text(encoding="utf-8")
        assert "Showing results for: {{ query | safe }}" in ws_search
    finally:
        ws.cleanup()
