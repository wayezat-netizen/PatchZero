"""CLI entry point for Member 3 end-to-end LangGraph agent demonstration."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.agents.graph import build_patchzero_graph
from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.core.patches.workspace import PatchWorkspace
from app.core.profiler.project_profiler import profile_project
from app.target_lab.app import create_app


def run_demo(
    *,
    repo_root: Path,
    mode: str = "ASSISTED_FIX",
    cases: set[str] | None = None,
    target_url: str = "testclient",
) -> dict:
    """Run static analysis -> LangGraph (Planner -> Red-Team -> Blue-Team -> Verifier)."""
    lab_root = repo_root / "app" / "target_lab"
    profile = profile_project(lab_root)
    report = AnalyzerOrchestrator().scan(lab_root, profile)
    findings = [f.model_dump(mode="json") for f in report.findings]

    # Normalize paths relative to repo_root for workspace patching
    for f in findings:
        loc = f.get("location") or {}
        path = str(loc.get("path") or "").replace("\\", "/")
        if path and not path.startswith("app/"):
            loc["path"] = f"app/target_lab/{path}"

    if cases:
        from app.agents.planner import infer_case_id

        filtered = []
        seen_cases: set[str] = set()
        for f in findings:
            cid = infer_case_id(f)
            if cid in cases and cid not in seen_cases:
                seen_cases.add(cid)
                filtered.append(f)
        findings = filtered

    ws = PatchWorkspace.create(repo_root)
    try:
        flask_client = None
        if target_url == "testclient":
            app = create_app({"TESTING": True, "LAB_MODE": True})
            flask_client = app.test_client()

        compiled = build_patchzero_graph(workspace=ws, flask_client=flask_client)
        final_state = compiled.invoke(
            {
                "job_id": "cli-member3-demo",
                "project_id": "patchzero-lab",
                "workspace_id": ws.workspace_id,
                "workspace_root": str(ws.workspace_root),
                "original_root": str(ws.original_root),
                "mode": mode,
                "scope": {"lab_mode": True, "target_url": target_url},
                "project_profile": report.profile,
                "findings": findings,
            }
        )
        return {
            "final_status": final_state.get("final_status"),
            "original_untouched": ws.verify_original_untouched(),
            "findings_summary": [
                {
                    "case_id": f.get("benchmark_case_id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "status": f.get("status"),
                }
                for f in (final_state.get("findings") or [])
            ],
            "patches_count": len(final_state.get("patches") or []),
            "verifications": [
                {
                    "patch_id": v.get("patch_id"),
                    "reattack_status": v.get("reattack_status"),
                    "build_status": v.get("build_status"),
                    "regression": v.get("test_summary"),
                    "final_status": v.get("final_status"),
                }
                for v in (final_state.get("verifications") or [])
            ],
            "events": final_state.get("events") or [],
        }
    finally:
        ws.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="PatchZero Member 3 Agent Workflow CLI")
    parser.add_argument("--mode", choices=["REPORT_ONLY", "ASSISTED_FIX"], default="ASSISTED_FIX")
    parser.add_argument("--cases", default="V01,V03", help="Comma-separated benchmark cases (e.g. V01,V03)")
    parser.add_argument("--target-url", default="testclient", help="'testclient' or http://127.0.0.1:5001")
    args = parser.parse_args()

    selected = {c.strip().upper() for c in args.cases.split(",") if c.strip()} if args.cases else None
    result = run_demo(repo_root=Path.cwd(), mode=args.mode, cases=selected, target_url=args.target_url)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
