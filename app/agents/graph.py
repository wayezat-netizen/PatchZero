"""LangGraph state graph for PatchZero agent workflow (Spec Sec 6.4, 6.5, 9.1)."""

from __future__ import annotations

from typing import Any, Callable

from langgraph.graph import END, START, StateGraph

from app.agents.blue_team import propose_patch_for_finding
from app.agents.llm_provider import LLMProvider, get_llm_provider
from app.agents.planner import triage_findings_node
from app.agents.red_team import LAB_TEST_CATALOG, validate_target_scope, verify_finding_in_lab
from app.agents.state import PatchZeroState, make_event
from app.core.patches.diff_validator import DiffApplicationError, DiffValidationError
from app.core.patches.schema import Patch
from app.core.patches.workspace import PatchWorkspace
from app.core.verification.verifier import PatchVerifier


def _find_active(state: PatchZeroState) -> dict[str, Any] | None:
    fid = state.get("active_finding_id")
    for f in state.get("findings") or []:
        if f.get("finding_id") == fid:
            return f
    return None


def _update_finding(findings: list[dict[str, Any]], updated: dict[str, Any]) -> list[dict[str, Any]]:
    fid = updated.get("finding_id")
    return [updated if f.get("finding_id") == fid else f for f in findings]


def build_patchzero_graph(
    *,
    workspace: PatchWorkspace | None = None,
    llm: LLMProvider | None = None,
    verifier: PatchVerifier | None = None,
    flask_client: Any = None,
    on_event: Callable[[dict[str, Any]], None] | None = None,
    on_stage: Callable[[str, int], None] | None = None,
):
    """Compile the PatchZero LangGraph workflow with deterministic verification gates."""
    provider = llm or get_llm_provider()
    patch_verifier = verifier or PatchVerifier()

    def _emit_event(events: list[dict[str, Any]], event: dict[str, Any]) -> None:
        events.append(event)
        if on_event is not None:
            on_event(event)

    def _emit_stage(status: str, progress: int) -> None:
        if on_stage is not None:
            on_stage(status, progress)

    def validate_scope_and_workspace(state: PatchZeroState) -> PatchZeroState:
        job_id = state.get("job_id", "local")
        mode = str(state.get("mode") or "REPORT_ONLY").upper()
        events = list(state.get("events") or [])
        errors = list(state.get("errors") or [])
        scope = dict(state.get("scope") or {})

        if mode == "ASSISTED_FIX" and not scope.get("patch_static_candidates", False):
            try:
                validate_target_scope(scope)
            except Exception as exc:
                errors.append(str(exc))
                _emit_event(
                    events,
                    make_event(
                        job_id=job_id,
                        stage="SYSTEM",
                        level="ERROR",
                        message=f"Scope validation failed: {exc}",
                    ),
                )
                return {
                    **state,
                    "mode": "REPORT_ONLY",
                    "events": events,
                    "errors": errors,
                    "final_status": "REJECTED",
                }

        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="SYSTEM",
                level="INFO",
                message=f"Workflow started in {mode} mode.",
            ),
        )
        return {
            **state,
            "mode": mode,
            "max_patch_attempts": int(state.get("max_patch_attempts", 2)),
            "patches": list(state.get("patches") or []),
            "verifications": list(state.get("verifications") or []),
            "events": events,
            "errors": errors,
        }

    def triage_node(state: PatchZeroState) -> PatchZeroState:
        prev_len = len(state.get("events") or [])
        out = triage_findings_node(state, llm=provider)
        if on_event is not None:
            for ev in (out.get("events") or [])[prev_len:]:
                on_event(ev)
        return out

    def route_by_mode(state: PatchZeroState) -> str:
        if state.get("mode") == "ASSISTED_FIX" and state.get("final_status") != "REJECTED":
            return "select_finding"
        return "finalize_report"

    def select_finding(state: PatchZeroState) -> PatchZeroState:
        queue = list(state.get("finding_queue") or [])
        if not queue:
            return {**state, "active_finding_id": None}
        next_id = queue.pop(0)
        return {
            **state,
            "finding_queue": queue,
            "active_finding_id": next_id,
            "exploit_result": None,
            "patch_proposal": None,
            "patch_attempt": 0,
            "verification": None,
        }

    def route_after_select(state: PatchZeroState) -> str:
        return "red_team_verify" if state.get("active_finding_id") else "finalize_report"

    def red_team_verify(state: PatchZeroState) -> PatchZeroState:
        job_id = state.get("job_id", "local")
        finding = _find_active(state)
        events = list(state.get("events") or [])
        if finding is None:
            return state

        _emit_stage("VERIFYING", 72)
        result = verify_finding_in_lab(
            finding,
            scope=dict(state.get("scope") or {}),
            flask_client=flask_client,
        )
        updated = dict(finding)
        updated["status"] = result.status
        if result.evidence is not None:
            ev_list = list(updated.get("evidence") or [])
            ev_list.append(result.evidence.model_dump(mode="json"))
            updated["evidence"] = ev_list

        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="RED_TEAM",
                level="SUCCESS" if result.status == "CONFIRMED" else "INFO",
                finding_id=updated.get("finding_id"),
                message=result.summary,
                metadata={"status": result.status, "case_id": result.case_id, "attempts": result.attempts},
            ),
        )
        return {
            **state,
            "findings": _update_finding(list(state.get("findings") or []), updated),
            "exploit_result": result.model_dump(mode="json"),
            "events": events,
        }

    def route_after_red_team(state: PatchZeroState) -> str:
        res = state.get("exploit_result") or {}
        if workspace is None:
            return "select_finding"
        if res.get("status") == "CONFIRMED":
            return "blue_team_propose"
        # For uploaded external codebases (without a running lab), allow Blue-Team + SAST/test verification
        if res.get("status") == "INCONCLUSIVE" and bool((state.get("scope") or {}).get("patch_static_candidates", False)):
            return "blue_team_propose"
        return "select_finding"

    def blue_team_propose(state: PatchZeroState) -> PatchZeroState:
        assert workspace is not None
        job_id = state.get("job_id", "local")
        finding = _find_active(state)
        events = list(state.get("events") or [])
        if finding is None:
            return state

        _emit_stage("PATCHING", 80)
        attempt_no = int(state.get("patch_attempt", 0)) + 1
        prev_ver = state.get("verification") or {}
        prev_feedback = prev_ver.get("failure_feedback")
        if not prev_feedback and state.get("patch_proposal"):
            prev_prop = state["patch_proposal"]
            if prev_prop.get("status") == "REJECTED":
                prev_feedback = prev_prop.get("rationale")

        workspace.snapshot(f"pre-attempt-{finding.get('finding_id')}-{attempt_no}")
        patch = propose_patch_for_finding(
            finding=finding,
            workspace_root=workspace.workspace_root,
            workspace_id=workspace.workspace_id,
            attempt_no=attempt_no,
            previous_failure=prev_feedback,
            llm=provider,
        )
        patch_dict = patch.model_dump(mode="json")
        patches = list(state.get("patches") or [])
        patches.append(patch_dict)

        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="BLUE_TEAM",
                level="INFO" if patch.status == "PROPOSED" else "WARNING",
                finding_id=finding.get("finding_id"),
                message=f"Blue-Team attempt #{attempt_no}: status={patch.status} ({patch.rationale})",
                metadata={"patch_id": patch.patch_id, "attempt_no": attempt_no},
            ),
        )
        return {
            **state,
            "patch_attempt": attempt_no,
            "patch_proposal": patch_dict,
            "patches": patches,
            "events": events,
        }

    def route_after_blue_team(state: PatchZeroState) -> str:
        prop = state.get("patch_proposal") or {}
        if prop.get("status") == "PROPOSED":
            return "apply_and_verify"
        max_retries = int(state.get("max_patch_attempts", 2))
        attempt_no = int(state.get("patch_attempt", 1))
        if prop.get("status") == "REJECTED" and attempt_no <= max_retries:
            return "blue_team_propose"
        return "mark_unresolved"

    def apply_and_verify(state: PatchZeroState) -> PatchZeroState:
        assert workspace is not None
        job_id = state.get("job_id", "local")
        finding = _find_active(state)
        prop = dict(state.get("patch_proposal") or {})
        events = list(state.get("events") or [])
        if finding is None:
            return state

        _emit_stage("TESTING", 88)
        patch_obj = Patch(**prop)
        allowed = {str((finding.get("location") or {}).get("path") or "").replace("\\", "/")}
        try:
            workspace.apply_diff(patch_obj.unified_diff, allowed_files=allowed)
            patch_obj.status = "APPLIED"
        except (DiffValidationError, DiffApplicationError) as exc:
            patch_obj.status = "REJECTED"
            patch_obj.rationale = f"Apply failed: {exc}"
            ver = {
                "patch_id": patch_obj.patch_id,
                "final_status": "REJECTED",
                "failure_feedback": patch_obj.rationale,
            }
            _emit_event(
                events,
                make_event(
                    job_id=job_id,
                    stage="VERIFY",
                    level="ERROR",
                    finding_id=finding.get("finding_id"),
                    message=patch_obj.rationale,
                ),
            )
            return {
                **state,
                "patch_proposal": patch_obj.model_dump(mode="json"),
                "verification": ver,
                "events": events,
            }

        case_id = str(finding.get("benchmark_case_id") or "")
        test_case = LAB_TEST_CATALOG.get(case_id)
        sec_test_name = test_case.security_test_name if test_case else None
        loc = finding.get("location") or {}

        ver_obj = patch_verifier.verify(
            workspace.workspace_root,
            patch_obj,
            security_test_name=sec_test_name,
            analyzer_rule_id=finding.get("analyzer_rule_id"),
            original_start_line=loc.get("start_line"),
        )
        ver_dict = ver_obj.model_dump(mode="json")
        verifications = list(state.get("verifications") or [])
        verifications.append(ver_dict)

        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="VERIFY",
                level="SUCCESS" if ver_obj.final_status == "VERIFIED" else "WARNING",
                finding_id=finding.get("finding_id"),
                message=(
                    f"Verification {ver_obj.final_status}: recheck={ver_obj.reattack_status}, "
                    f"regression={ver_obj.test_summary.passed} passed/{ver_obj.test_summary.failed} failed."
                ),
                metadata={"patch_id": patch_obj.patch_id, "final_status": ver_obj.final_status},
            ),
        )
        return {
            **state,
            "patch_proposal": patch_obj.model_dump(mode="json"),
            "verification": ver_dict,
            "verifications": verifications,
            "events": events,
        }

    def route_after_verify(state: PatchZeroState) -> str:
        ver = state.get("verification") or {}
        if ver.get("final_status") == "VERIFIED":
            return "accept_patch"
        max_retries = int(state.get("max_patch_attempts", 2))
        attempt_no = int(state.get("patch_attempt", 1))
        if attempt_no <= max_retries:
            return "rollback_and_retry"
        return "rollback_and_unresolved"

    def accept_patch(state: PatchZeroState) -> PatchZeroState:
        finding = _find_active(state)
        prop = dict(state.get("patch_proposal") or {})
        if finding is None:
            return state
        updated = dict(finding)
        updated["status"] = "VERIFIED"
        prop["status"] = "VERIFIED"
        patches = [prop if p.get("patch_id") == prop.get("patch_id") else p for p in (state.get("patches") or [])]
        return {
            **state,
            "findings": _update_finding(list(state.get("findings") or []), updated),
            "patch_proposal": prop,
            "patches": patches,
        }

    def rollback_and_retry(state: PatchZeroState) -> PatchZeroState:
        assert workspace is not None
        _emit_stage("ROLLING_BACK", 84)
        job_id = state.get("job_id", "local")
        finding = _find_active(state)
        attempt_no = int(state.get("patch_attempt", 1))
        fid = finding.get("finding_id") if finding else None
        snap_id = f"pre-attempt-{fid}-{attempt_no}"
        workspace.rollback(snap_id)
        events = list(state.get("events") or [])
        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="VERIFY",
                level="WARNING",
                finding_id=fid,
                message=f"Rolled back workspace to {snap_id} before retrying Blue-Team patch.",
            ),
        )
        return {**state, "events": events}

    def rollback_and_unresolved(state: PatchZeroState) -> PatchZeroState:
        assert workspace is not None
        _emit_stage("ROLLING_BACK", 92)
        job_id = state.get("job_id", "local")
        finding = _find_active(state)
        attempt_no = int(state.get("patch_attempt", 1))
        fid = finding.get("finding_id") if finding else None
        snap_id = f"pre-attempt-{fid}-{attempt_no}"
        workspace.rollback(snap_id)
        events = list(state.get("events") or [])
        if finding is not None:
            updated = dict(finding)
            updated["status"] = "UNRESOLVED"
            findings = _update_finding(list(state.get("findings") or []), updated)
        else:
            findings = list(state.get("findings") or [])
        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="VERIFY",
                level="ERROR",
                finding_id=fid,
                message="Retry budget exhausted; rolled back workspace and marked finding UNRESOLVED.",
            ),
        )
        return {**state, "findings": findings, "events": events}

    def mark_unresolved(state: PatchZeroState) -> PatchZeroState:
        finding = _find_active(state)
        if finding is None:
            return state
        updated = dict(finding)
        updated["status"] = "UNRESOLVED"
        return {
            **state,
            "findings": _update_finding(list(state.get("findings") or []), updated),
        }

    def finalize_report(state: PatchZeroState) -> PatchZeroState:
        job_id = state.get("job_id", "local")
        events = list(state.get("events") or [])
        final_status = (
            "REJECTED"
            if state.get("final_status") == "REJECTED"
            else ("REPORT_READY" if state.get("mode") == "REPORT_ONLY" else "COMPLETED")
        )
        _emit_event(
            events,
            make_event(
                job_id=job_id,
                stage="SYSTEM",
                level="SUCCESS" if final_status != "REJECTED" else "ERROR",
                message=f"Workflow finished with status={final_status}.",
            ),
        )
        return {**state, "events": events, "final_status": final_status}

    graph = StateGraph(PatchZeroState)
    graph.add_node("validate_scope_and_workspace", validate_scope_and_workspace)
    graph.add_node("triage_findings", triage_node)
    graph.add_node("select_finding", select_finding)
    graph.add_node("red_team_verify", red_team_verify)
    graph.add_node("blue_team_propose", blue_team_propose)
    graph.add_node("apply_and_verify", apply_and_verify)
    graph.add_node("accept_patch", accept_patch)
    graph.add_node("rollback_and_retry", rollback_and_retry)
    graph.add_node("rollback_and_unresolved", rollback_and_unresolved)
    graph.add_node("mark_unresolved", mark_unresolved)
    graph.add_node("finalize_report", finalize_report)

    graph.add_edge(START, "validate_scope_and_workspace")
    graph.add_edge("validate_scope_and_workspace", "triage_findings")
    graph.add_conditional_edges(
        "triage_findings",
        route_by_mode,
        {"select_finding": "select_finding", "finalize_report": "finalize_report"},
    )
    graph.add_conditional_edges(
        "select_finding",
        route_after_select,
        {"red_team_verify": "red_team_verify", "finalize_report": "finalize_report"},
    )
    graph.add_conditional_edges(
        "red_team_verify",
        route_after_red_team,
        {"blue_team_propose": "blue_team_propose", "select_finding": "select_finding"},
    )
    graph.add_conditional_edges(
        "blue_team_propose",
        route_after_blue_team,
        {
            "apply_and_verify": "apply_and_verify",
            "blue_team_propose": "blue_team_propose",
            "mark_unresolved": "mark_unresolved",
        },
    )
    graph.add_conditional_edges(
        "apply_and_verify",
        route_after_verify,
        {
            "accept_patch": "accept_patch",
            "rollback_and_retry": "rollback_and_retry",
            "rollback_and_unresolved": "rollback_and_unresolved",
        },
    )
    graph.add_edge("accept_patch", "select_finding")
    graph.add_edge("rollback_and_retry", "blue_team_propose")
    graph.add_edge("rollback_and_unresolved", "select_finding")
    graph.add_edge("mark_unresolved", "select_finding")
    graph.add_edge("finalize_report", END)

    return graph.compile()
