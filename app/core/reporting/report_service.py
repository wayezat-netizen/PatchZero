"""Report generation and evaluation metrics service (Spec Sec 11.1, 16.2)."""

from __future__ import annotations

from collections import Counter
import html
from typing import Any


def compute_metrics(
    *,
    findings: list[dict[str, Any]],
    patches: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute honest evaluation metrics per Spec Sec 16.2."""
    severity_counts = Counter(str(f.get("severity", "MEDIUM")).upper() for f in findings)
    status_counts = Counter(str(f.get("status", "CANDIDATE")).upper() for f in findings)
    confirmed_or_beyond = sum(
        status_counts[s] for s in ("CONFIRMED", "PATCHED", "VERIFIED", "UNRESOLVED")
    )
    red_team_tested = confirmed_or_beyond + status_counts["NOT_CONFIRMED"]
    verified_patches = sum(1 for v in verifications if v.get("final_status") == "VERIFIED")
    rejected_patches = sum(1 for v in verifications if v.get("final_status") == "REJECTED")

    return {
        "total_findings": len(findings),
        "severity_counts": dict(severity_counts),
        "status_counts": dict(status_counts),
        "red_team_tested": red_team_tested,
        "confirmed_count": confirmed_or_beyond,
        "exploit_confirmation_rate": round(confirmed_or_beyond / red_team_tested, 3) if red_team_tested else 0.0,
        "patches_proposed": len(patches),
        "patches_verified": verified_patches,
        "patches_rejected": rejected_patches,
        "verified_patch_rate": round(verified_patches / len(verifications), 3) if verifications else 0.0,
    }


def build_json_report(
    *,
    project: dict[str, Any],
    job: dict[str, Any],
    findings: list[dict[str, Any]],
    patches: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build canonical downloadable JSON report."""
    return {
        "report_version": "1.0",
        "disclaimer": (
            "PatchZero cannot guarantee detection of all vulnerabilities or prove an application "
            "is completely secure. Static findings are candidates until confirmed with evidence."
        ),
        "project": {
            "project_id": project["project_id"],
            "name": project["name"],
            "source_type": project["source_type"],
            "source_ref_redacted": project["source_ref_redacted"],
            "partial_analysis": project.get("partial_analysis", False),
            "profile": project.get("profile_json", {}),
        },
        "job": {
            "job_id": job["job_id"],
            "mode": job["mode"],
            "status": job["status"],
            "started_at": job["started_at"],
            "finished_at": job.get("finished_at"),
            "coverage": job.get("coverage_json", {}),
            "analyzer_runs": job.get("analyzer_runs_json", []),
        },
        "metrics": compute_metrics(findings=findings, patches=patches, verifications=verifications),
        "findings": findings,
        "patches": patches,
        "verifications": verifications,
        "events": events,
    }


def build_html_report(report_data: dict[str, Any]) -> str:
    """Render a self-contained, XSS-safe HTML security report."""
    esc = html.escape
    project = report_data["project"]
    job = report_data["job"]
    metrics = report_data["metrics"]
    findings = report_data["findings"]
    patches = report_data["patches"]
    verifications = report_data["verifications"]

    finding_rows = "\n".join(
        f"<tr>"
        f"<td>{esc(str(f.get('severity', '')))}</td>"
        f"<td>{esc(str(f.get('status', '')))}</td>"
        f"<td>{esc(str(f.get('title', '')))}</td>"
        f"<td>{esc(', '.join(f.get('cwe_ids') or []))}</td>"
        f"<td><code>{esc(str((f.get('location') or {}).get('path') or ''))}:"
        f"{esc(str((f.get('location') or {}).get('start_line') or ''))}</code></td>"
        f"</tr>"
        for f in findings
    ) or "<tr><td colspan='5'>No findings recorded.</td></tr>"

    patch_blocks = "\n".join(
        f"<div class='card'><h4>Patch {esc(p.get('patch_id', ''))} ({esc(p.get('status', ''))})</h4>"
        f"<p>{esc(p.get('rationale', ''))}</p>"
        f"<pre>{esc(p.get('unified_diff', ''))}</pre></div>"
        for p in patches
    ) or "<p>No patches generated.</p>"

    ver_blocks = "\n".join(
        f"<tr><td>{esc(v.get('patch_id', ''))}</td>"
        f"<td>{esc(v.get('reattack_status', ''))}</td>"
        f"<td>{esc(v.get('build_status', ''))}</td>"
        f"<td>{esc(str((v.get('test_summary') or {}).get('passed', 0)))} passed / "
        f"{esc(str((v.get('test_summary') or {}).get('failed', 0)))} failed</td>"
        f"<td><strong>{esc(v.get('final_status', ''))}</strong></td></tr>"
        for v in verifications
    ) or "<tr><td colspan='5'>No verifications executed.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>PatchZero Security Report - {esc(project['name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 1.5rem; }}
  th, td {{ border: 1px solid #334155; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #1e293b; }}
  pre {{ background: #020617; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }}
  .note {{ color: #94a3b8; font-size: 0.9rem; }}
</style>
</head>
<body>
  <h1>PatchZero Security Assessment Report</h1>
  <p class="note">{esc(report_data['disclaimer'])}</p>
  <div class="card">
    <h3>Project &amp; Job Summary</h3>
    <p><strong>Project:</strong> {esc(project['name'])} ({esc(project['source_type'])})</p>
    <p><strong>Job ID:</strong> <code>{esc(job['job_id'])}</code> | <strong>Mode:</strong> {esc(job['mode'])} | <strong>Status:</strong> {esc(job['status'])}</p>
    <p><strong>Total Findings:</strong> {metrics['total_findings']} | <strong>Confirmed:</strong> {metrics['confirmed_count']} | <strong>Verified Patches:</strong> {metrics['patches_verified']}</p>
  </div>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Status</th><th>Title</th><th>CWE</th><th>Location</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
  <h2>Patch Proposals</h2>
  {patch_blocks}
  <h2>Verification Gates</h2>
  <table>
    <thead><tr><th>Patch ID</th><th>Re-Attack</th><th>Build</th><th>Regression</th><th>Final Status</th></tr></thead>
    <tbody>{ver_blocks}</tbody>
  </table>
</body>
</html>"""
