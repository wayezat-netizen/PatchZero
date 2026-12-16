"""PatchZero Developer Security Console — 9-Screen Streamlit UI (Spec Sec 10)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import time

from dotenv import load_dotenv
import streamlit as st
import streamlit.components.v1 as components

from app.core.intake.intake_manager import (
    IntakeError,
    create_project_from_files,
    create_project_from_github,
    create_project_from_local_lab,
    create_project_from_url,
    create_project_from_zip,
)
from app.core.orchestrator.job_service import JobService
from app.core.reporting.report_service import build_html_report, build_json_report
from app.core.storage import PatchZeroStore, resolve_storage_paths


load_dotenv(override=False)

st.set_page_config(
    page_title="PatchZero — Developer Security Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .stApp { background-color: #0b1120; color: #e2e8f0; }
      section[data-testid="stSidebar"] { background-color: #0f172a; border-right: 1px solid #1e293b; }
      .pz-card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem; margin-bottom: 0.75rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_services() -> tuple[PatchZeroStore, JobService, Path]:
    repo_root = Path(__file__).resolve().parents[2]
    art_root, db_path = resolve_storage_paths(repo_root)
    store = PatchZeroStore(db_path)
    job_service = JobService(store=store, artifacts_root=art_root, repo_root=repo_root)
    return store, job_service, art_root


store, job_service, artifacts_root = get_services()

if "active_project_id" not in st.session_state:
    st.session_state.active_project_id = None
if "active_job_id" not in st.session_state:
    st.session_state.active_job_id = None
if "active_finding_id" not in st.session_state:
    st.session_state.active_finding_id = None
if "scan_exclusions" not in st.session_state:
    st.session_state.scan_exclusions = ""
if "scan_timeout" not in st.session_state:
    st.session_state.scan_timeout = 60
if "patch_static_candidates" not in st.session_state:
    st.session_state.patch_static_candidates = True
if "url_active_mode" not in st.session_state:
    st.session_state.url_active_mode = False
if "_pending_screen" not in st.session_state:
    st.session_state._pending_screen = None


def _set_flash(level: str, message: str) -> None:
    st.session_state._pz_flash = (level, message)


def _render_flash() -> None:
    item = st.session_state.pop("_pz_flash", None)
    if not item:
        return
    level, message = item
    getattr(st, level, st.info)(message)


def _set_section_flash(section: str, level: str, message: str) -> None:
    flashes = dict(st.session_state.get("_pz_section_flashes") or {})
    flashes[section] = (level, message)
    st.session_state._pz_section_flashes = flashes


def _render_section_flash(section: str) -> None:
    flashes = dict(st.session_state.get("_pz_section_flashes") or {})
    item = flashes.pop(section, None)
    st.session_state._pz_section_flashes = flashes
    if not item:
        return
    level, message = item
    getattr(st, level, st.info)(message)


def _scroll_to_top_if_needed() -> None:
    if not st.session_state.pop("_pz_scroll_top", False):
        return
    components.html(
        """
        <script>
          const doc = window.parent.document;
          const targets = [
            doc.querySelector('section.main'),
            doc.querySelector('[data-testid="stAppViewContainer"]'),
            doc.querySelector('[data-testid="stMain"]'),
            doc.documentElement,
            doc.body,
          ];
          targets.forEach((el) => { if (el) el.scrollTop = 0; });
          window.parent.scrollTo(0, 0);
        </script>
        """,
        height=0,
    )


def _severity_badge(sev: str) -> str:
    s = sev.upper()
    return f"[{s}]"


def _infer_legacy_error_guidance(err: str) -> str:
    low = err.lower()
    if "sslerror" in low or "certificate" in low:
        return (
            "This HTTPS target failed TLS/SSL certificate verification. "
            "Try changing `https://` to `http://` if the site serves plain HTTP (e.g. `http://demo.testfire.net`), "
            "fix the server's TLS certificate, or test locally against `http://127.0.0.1:5001`."
        )
    if "timeout" in low:
        return (
            "The target server did not respond in time (slow, overloaded, or blocked). "
            "Verify it opens in your browser, increase the timeout in **2. Scan Configuration**, "
            "or use the local Target Lab (`http://127.0.0.1:5001`)."
        )
    if "connectionerror" in low:
        return (
            "Could not connect to the target host. Check the URL spelling and network access, "
            "or start the local Target Lab (`python -m app.target_lab.app`) for `http://127.0.0.1:5001`."
        )
    return ""


def _render_analyzer_notices(job: dict) -> None:
    """Display user-friendly error and remediation guidance when an analyzer or target URL fails."""
    for run in job.get("analyzer_runs_json") or []:
        if not isinstance(run, dict):
            continue
        err = run.get("error")
        if not err:
            continue
        guidance = run.get("error_guidance") or _infer_legacy_error_guidance(str(err))
        analyzer_name = run.get("analyzer", "analyzer")
        is_failed = run.get("status") == "FAILED" or run.get("exit_code") not in (None, 0)
        msg = f"**{analyzer_name} notice:** {err}"
        if guidance:
            msg += f"\n\n**How to fix:** {guidance}"
        if is_failed:
            st.error(msg)
        else:
            st.warning(msg)


def _active_job() -> dict | None:
    jid = st.session_state.active_job_id
    if jid:
        return store.get_job(jid)
    jobs = store.list_jobs()
    if jobs:
        st.session_state.active_job_id = jobs[0]["job_id"]
        return jobs[0]
    return None


def _active_project() -> dict | None:
    pid = st.session_state.active_project_id
    if pid:
        return store.get_project(pid)
    projects = store.list_projects()
    if projects:
        st.session_state.active_project_id = projects[0]["project_id"]
        return projects[0]
    return None


SCREENS = [
    "1. Home / New Scan",
    "2. Scan Configuration",
    "3. Live Scan / Battle Log",
    "4. Findings Dashboard",
    "5. Finding Detail",
    "6. Patch Review",
    "7. Verification Result",
    "8. Reports / History",
    "9. Settings / Safety",
]

ACTIVE_JOB_STATES = {
    "CREATED",
    "VALIDATING",
    "PROFILED",
    "SCANNING",
    "TRIAGING",
    "VERIFYING",
    "PATCHING",
    "TESTING",
    "ROLLING_BACK",
}

with st.sidebar:
    st.title("🛡️ PatchZero")
    st.caption("Autonomous Red-Team & Self-Healing Console")
    if st.session_state.get("_pending_screen") in SCREENS:
        st.session_state.nav_screen = st.session_state.pop("_pending_screen")
    selected_screen = st.radio("Navigation", SCREENS, key="nav_screen", label_visibility="collapsed")
    st.divider()
    cur_proj = _active_project()
    cur_job = _active_job()
    st.markdown(f"**Active Project:** `{cur_proj['project_id'] if cur_proj else 'None'}`")
    st.markdown(f"**Active Job:** `{cur_job['job_id'] if cur_job else 'None'}`")
    if cur_job:
        st.markdown(f"**Job Status:** `{cur_job['status']}` ({cur_job['progress']}%)")
    st.divider()
    st.info("Never trust, always verify. Scanner output is a lead until confirmed with evidence.")

_scroll_to_top_if_needed()
_render_flash()


# ---------------------------------------------------------------------------
# 1. Home / New Scan
# ---------------------------------------------------------------------------
if selected_screen == SCREENS[0]:
    st.header("1. Home / New Scan")
    st.write("Select a source project or authorized URL, confirm ownership/scope, and launch a background security scan.")

    tab_lab, tab_zip, tab_files, tab_git, tab_url = st.tabs(
        ["Local Target Lab", "ZIP Upload", "Individual Files", "Public GitHub", "Website URL"]
    )

    with tab_lab:
        lab_name = st.text_input("Project Name", value="PatchZero Target Lab (Flask/SQLite)", key="lab_name")
        if st.button("Load Target Lab Snapshot", type="primary"):
            try:
                rec = create_project_from_local_lab(
                    name=lab_name,
                    lab_source_root=job_service.repo_root / "app" / "target_lab",
                    artifacts_root=artifacts_root,
                )
                data = rec.model_dump(mode="json")
                store.save_project(data)
                st.session_state.active_project_id = data["project_id"]
                st.success(f"Loaded Target Lab snapshot: `{data['project_id']}` ({data['snapshot_checksum_count']} files)")
            except IntakeError as exc:
                st.error(f"Intake error ({exc.code}): {exc}")

    with tab_zip:
        zip_name = st.text_input("Project Name", value="Uploaded ZIP Project", key="zip_name")
        uploaded_zip = st.file_uploader("Upload source ZIP (max 25 MB; traversal & symlinks blocked)", type=["zip"])
        if st.button("Validate & Extract ZIP"):
            if uploaded_zip is None:
                st.warning("Please select a ZIP file first.")
            else:
                try:
                    rec = create_project_from_zip(
                        name=zip_name,
                        zip_bytes=uploaded_zip.read(),
                        artifacts_root=artifacts_root,
                        filename=uploaded_zip.name,
                    )
                    data = rec.model_dump(mode="json")
                    store.save_project(data)
                    st.session_state.active_project_id = data["project_id"]
                    st.success(f"Extracted immutable snapshot `{data['project_id']}` ({data['snapshot_checksum_count']} files).")
                except IntakeError as exc:
                    st.error(f"Blocked ({exc.code}): {exc}")

    with tab_files:
        files_name = st.text_input("Project Name", value="Selected Source Files", key="files_name")
        uploaded_files = st.file_uploader("Upload individual code files (marked partial analysis)", accept_multiple_files=True)
        if st.button("Ingest Selected Files"):
            if not uploaded_files:
                st.warning("Select one or more files.")
            else:
                try:
                    pairs = [(f.name, f.read()) for f in uploaded_files]
                    rec = create_project_from_files(name=files_name, files=pairs, artifacts_root=artifacts_root)
                    data = rec.model_dump(mode="json")
                    store.save_project(data)
                    st.session_state.active_project_id = data["project_id"]
                    st.success(f"Ingested {len(pairs)} file(s) as partial-analysis project `{data['project_id']}`.")
                except IntakeError as exc:
                    st.error(f"Blocked ({exc.code}): {exc}")

    with tab_git:
        git_name = st.text_input("Project Name", value="GitHub Repo", key="git_name")
        git_url = st.text_input("Public GitHub URL (https://github.com/owner/repo)", key="git_url")
        if st.button("Shallow Clone Public Repo"):
            try:
                rec = create_project_from_github(name=git_name, repo_url=git_url, artifacts_root=artifacts_root)
                data = rec.model_dump(mode="json")
                store.save_project(data)
                st.session_state.active_project_id = data["project_id"]
                st.success(f"Cloned `{data['project_id']}` ({data['snapshot_checksum_count']} files).")
            except IntakeError as exc:
                st.error(f"Clone error ({exc.code}): {exc}")

    with tab_url:
        st.warning("URL-only scans are black-box assessments and cannot inspect server-side source code.")
        url_name = st.text_input("Target Name", value="Authorized URL Target", key="url_name")
        target_url = st.text_input("Target URL (e.g., http://127.0.0.1:5001)", key="target_url")
        st.caption(
            "Tip: Use `http://` for plain-HTTP test sites (e.g. `http://127.0.0.1:5001` or `http://demo.testfire.net`). "
            "`https://` targets require a valid, trusted SSL/TLS certificate."
        )
        url_lab = st.checkbox("Target is local PatchZero lab (127.0.0.1 / localhost)", value=True)
        url_auth = st.checkbox("I confirm explicit written authorization to assess this target", value=False)
        url_active = st.checkbox("Enable bounded non-destructive active checks (XSS/Redirect probes)", value=False)
        url_active_confirm = True
        if url_active:
            url_active_confirm = st.checkbox(
                "Second confirmation: I authorize sending bounded active GET test probes to this host",
                value=False,
            )
        if st.button("Register Authorized URL"):
            if url_active and not url_active_confirm:
                st.error("Second confirmation is required to enable active checks.")
            else:
                try:
                    rec = create_project_from_url(
                        name=url_name,
                        target_url=target_url,
                        authorized=url_auth,
                        lab_mode=url_lab,
                        artifacts_root=artifacts_root,
                    )
                    data = rec.model_dump(mode="json")
                    store.save_project(data)
                    st.session_state.active_project_id = data["project_id"]
                    st.session_state.url_active_mode = url_active
                    st.success(f"Registered URL target `{data['project_id']}`.")
                except IntakeError as exc:
                    st.error(f"Blocked ({exc.code}): {exc}")

    st.divider()
    st.subheader("Launch Scan Job")
    proj = _active_project()
    if proj:
        col1, col2 = st.columns(2)
        with col1:
            mode_options = ["REPORT_ONLY"] if proj["source_type"] == "website_url" else ["REPORT_ONLY", "ASSISTED_FIX"]
            scan_mode = st.selectbox("Scan Mode", mode_options)
            auth_ok = st.checkbox("I confirm I own or am authorized to scan this project/target", value=True)
        with col2:
            if proj["source_type"] == "local_lab":
                cases_input = st.text_input(
                    "Optional Lab Case Filter (blank = scan all 18 cases; e.g. V01,V03)",
                    value="",
                )
                lab_url = st.text_input("Lab Target Scope URL", value="testclient")
            else:
                cases_input = ""
                lab_url = ""
                if proj["source_type"] == "website_url":
                    st.info(f"DAST Mode: {'Bounded Active' if st.session_state.url_active_mode else 'Passive Only (Default)'}")
                else:
                    st.info("External project: ASSISTED_FIX uses Blue-Team + SAST re-check + project pytest discovery.")

        if st.button("🚀 Start Background Scan", type="primary", disabled=not auth_ok):
            selected = {c.strip().upper() for c in cases_input.split(",") if c.strip()} if cases_input.strip() else None
            exclusions = [e.strip() for e in st.session_state.scan_exclusions.split(",") if e.strip()]
            if proj["source_type"] == "website_url":
                scope = {
                    "target_url": proj["source_ref_redacted"],
                    "authorized": True,
                    "lab_mode": "127.0.0.1" in proj["source_ref_redacted"] or "localhost" in proj["source_ref_redacted"],
                    "active_mode": bool(st.session_state.url_active_mode),
                }
            elif proj["source_type"] == "local_lab":
                scope = {
                    "lab_mode": True,
                    "target_url": lab_url.strip() or "testclient",
                    "exclusions": exclusions,
                }
            else:
                scope = {
                    "lab_mode": False,
                    "patch_static_candidates": bool(st.session_state.patch_static_candidates),
                    "exclusions": exclusions,
                }

            job = job_service.start_scan(
                project_id=proj["project_id"],
                mode=scan_mode,
                scope=scope,
                timeout_seconds=int(st.session_state.scan_timeout),
                run_async=True,
                selected_cases=selected,
            )
            st.session_state.active_job_id = job["job_id"]
            st.success(f"Background scan started: `{job['job_id']}`. Open **3. Live Scan / Battle Log** to monitor progress.")
    else:
        st.info("Load or upload a project above to start a scan.")

    st.subheader("Recent Projects & Jobs")
    c1, c2 = st.columns(2)
    with c1:
        for p in store.list_projects()[:5]:
            if st.button(f"Select Project: {p['name']} ({p['project_id']})", key=f"sel_p_{p['project_id']}"):
                st.session_state.active_project_id = p["project_id"]
                st.rerun()
    with c2:
        for j in store.list_jobs()[:5]:
            if st.button(f"Select Job: {j['job_id']} [{j['status']}]", key=f"sel_j_{j['job_id']}"):
                st.session_state.active_job_id = j["job_id"]
                st.session_state.active_project_id = j["project_id"]
                st.rerun()


# ---------------------------------------------------------------------------
# 2. Scan Configuration
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[1]:
    st.header("2. Scan Configuration")
    proj = _active_project()
    if not proj:
        st.info("No project selected. Go to **1. Home / New Scan** first.")
    else:
        st.subheader(f"Project: {proj['name']} (`{proj['project_id']}`)")
        st.markdown(f"- **Source Type:** `{proj['source_type']}` | **Reference:** `{proj['source_ref_redacted']}`")
        st.markdown(f"- **Partial Analysis:** `{proj.get('partial_analysis', False)}` | **Immutable Snapshot Files:** `{proj.get('snapshot_checksum_count', 0)}`")

        st.subheader("Analysis & Policy Options")
        excl = st.text_input("Path Exclusions (comma-separated)", value=st.session_state.scan_exclusions)
        timeout = st.number_input("Analyzer / Verifier Timeout (seconds)", min_value=10, max_value=300, value=int(st.session_state.scan_timeout))
        patch_static = st.checkbox(
            "Allow Blue-Team patch proposals for unconfirmed static candidates on uploaded repos",
            value=bool(st.session_state.patch_static_candidates),
        )
        if st.button("Save Scan Configuration"):
            st.session_state.scan_exclusions = excl
            st.session_state.scan_timeout = int(timeout)
            st.session_state.patch_static_candidates = patch_static
            st.success("Scan configuration updated for upcoming scans.")

        prof = proj.get("profile_json") or {}
        st.subheader("Detected Project Inventory")
        st.json(
            {
                "languages": prof.get("languages", {}),
                "frameworks": prof.get("frameworks", []),
                "manifests": prof.get("manifests", []),
                "test_command_hints": prof.get("test_command_hints", []),
                "excluded_file_count": prof.get("excluded_file_count", 0),
            }
        )
        st.warning(
            "Safety Policy: Uploaded code is never imported or executed in the backend process. "
            "Patches apply only to a disposable copy, and active Red-Team checks are restricted to authorized scope."
        )


# ---------------------------------------------------------------------------
# 3. Live Scan / Battle Log
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[2]:
    st.header("3. Live Scan / Battle Log")
    job = _active_job()
    if not job:
        st.info("No scan job selected yet.")
    else:
        col_a, col_b, col_c = st.columns([2, 1, 1])
        col_a.metric("Job Status", job["status"])
        col_b.metric("Mode", job["mode"])
        col_c.metric("Progress", f"{job['progress']}%")
        st.progress(min(100, max(0, int(job["progress"]))))

        b1, b2 = st.columns(2)
        if b1.button("🔄 Refresh Battle Log"):
            st.rerun()
        if b2.button("🛑 Stop Job"):
            job_service.stop_job(job["job_id"])
            st.warning("Cancellation requested.")
            st.rerun()

        if job.get("error_message"):
            st.error(f"Job Error ({job.get('error_code')}): {job['error_message']}")

        _render_analyzer_notices(job)

        if job.get("analyzer_runs_json"):
            st.subheader("Analyzer Runs")
            st.table(job["analyzer_runs_json"])

        st.subheader("Live Event Feed")
        events = store.get_events(job["job_id"], limit=300)
        if not events:
            st.info("Waiting for events...")
        else:
            for ev in reversed(events):
                st.markdown(
                    f"- `{ev['timestamp'][:19]}` **[{ev['stage']} | {ev['level']}]** {ev['message']}"
                )

        if job["status"] in ACTIVE_JOB_STATES:
            time.sleep(0.8)
            st.rerun()


# ---------------------------------------------------------------------------
# 4. Findings Dashboard
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[3]:
    st.header("4. Findings Dashboard")
    job = _active_job()
    if not job:
        st.info("Run a scan job first.")
    else:
        findings = store.get_findings(job["job_id"])
        coverage = (job.get("coverage_json") or {}).get("languages") or {}
        if coverage:
            st.subheader("Language & Analyzer Coverage")
            cov_rows = [
                {
                    "Language": lang,
                    "Status": info.get("status"),
                    "Eligible Files": info.get("eligible_files"),
                    "Files Analyzed": info.get("files_analyzed"),
                    "Coverage Ratio": info.get("coverage_ratio"),
                    "Patch Capable": info.get("patch_capable"),
                }
                for lang, info in coverage.items()
            ]
            st.table(cov_rows)
            st.caption(job["coverage_json"].get("note", ""))

        _render_analyzer_notices(job)

        f1, f2, f3 = st.columns(3)
        sev_filter = f1.selectbox("Filter Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        status_filter = f2.selectbox(
            "Filter Status",
            ["ALL", "CANDIDATE", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE", "PATCHED", "VERIFIED", "UNRESOLVED"],
        )
        search_q = f3.text_input("Search title / CWE / path / URL", value="")

        filtered = findings
        if sev_filter != "ALL":
            filtered = [f for f in filtered if f.get("severity") == sev_filter]
        if status_filter != "ALL":
            filtered = [f for f in filtered if f.get("status") == status_filter]
        if search_q.strip():
            q = search_q.strip().lower()
            filtered = [
                f for f in filtered
                if q in str(f.get("title", "")).lower()
                or q in str((f.get("location") or {}).get("path") or "").lower()
                or q in str((f.get("location") or {}).get("url") or "").lower()
                or any(q in c.lower() for c in (f.get("cwe_ids") or []))
            ]

        st.subheader(f"Findings ({len(filtered)} shown / {len(findings)} total)")
        if not filtered:
            if not findings:
                st.info("No vulnerabilities were recorded for this scan.")
            else:
                st.info("No findings match the current filters.")
            if not findings and job.get("workspace_root") and Path(job["workspace_root"]).is_dir():
                st.success("All scanned findings in the patched workspace are resolved!")
                if st.button("🚀 Go to 6. Patch Review to Download / Push to GitHub", type="primary"):
                    st.session_state._pending_screen = SCREENS[5]
                    st.session_state._pz_scroll_top = True
                    st.rerun()
        else:
            for f in filtered:
                loc = f.get("location") or {}
                loc_str = f"{loc.get('path')}:{loc.get('start_line')}" if loc.get("path") else f"{loc.get('method', 'GET')} {loc.get('url')}"
                c1, c2 = st.columns([5, 1])
                c1.markdown(
                    f"**{_severity_badge(f.get('severity', 'MEDIUM'))}** | "
                    f"`{f.get('status', 'CANDIDATE')}` | **{f.get('title')}**  \n"
                    f"CWE: `{', '.join(f.get('cwe_ids') or ['N/A'])}` | "
                    f"Location: `{loc_str}` | Analyzer: `{f.get('analyzer')}`"
                )
                if c2.button("Inspect", key=f"insp_{f['finding_id']}"):
                    st.session_state.active_finding_id = f["finding_id"]
                    st.session_state._pending_screen = SCREENS[4]
                    st.session_state._pz_scroll_top = True
                    st.rerun()


# ---------------------------------------------------------------------------
# 5. Finding Detail
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[4]:
    st.header("5. Finding Detail")
    job = _active_job()
    findings = store.get_findings(job["job_id"]) if job else []
    if not findings:
        st.info("No findings available. Run a scan first.")
    else:
        id_map = {f"{f.get('title')} ({f.get('finding_id')[:8]})": f["finding_id"] for f in findings}
        labels = list(id_map.keys())
        default_idx = 0
        if st.session_state.active_finding_id:
            for idx, lbl in enumerate(labels):
                if id_map[lbl] == st.session_state.active_finding_id:
                    default_idx = idx
                    break
        chosen = st.selectbox("Select Finding", labels, index=default_idx)
        fid = id_map[chosen]
        st.session_state.active_finding_id = fid
        f = store.get_finding(fid) or {}
        loc = f.get("location") or {}
        loc_str = f"{loc.get('path')}:{loc.get('start_line')}" if loc.get("path") else f"{loc.get('method', 'GET')} {loc.get('url')} ({loc.get('parameter') or 'body/headers'})"

        st.subheader(f.get("title", ""))
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Severity", f.get("severity", "N/A"))
        m2.metric("Confidence", f.get("confidence", "N/A"))
        m3.metric("Status", f.get("status", "CANDIDATE"))
        m4.metric("CWE", ", ".join(f.get("cwe_ids") or ["N/A"]))

        st.markdown(f"**Location:** `{loc_str}` | **OWASP:** `{f.get('owasp_category')}`")
        st.markdown(f"**Description:** {f.get('description')}")
        st.markdown(f"**Remediation Guidance:** {f.get('remediation') or 'See triage below.'}")

        if f.get("triage"):
            tr = f["triage"]
            st.info(
                f"**AI Triage Explanation:** {tr.get('explanation', '')}\n\n"
                f"**Impact:** {tr.get('impact', 'N/A')}"
            )

        st.subheader("Evidence (Secrets Redacted)")
        for ev in f.get("evidence") or []:
            if ev.get("source_excerpt"):
                st.code(ev["source_excerpt"], language=f.get("language") or "text")
            if ev.get("redacted_request") or ev.get("response_summary"):
                st.markdown(
                    f"- **HTTP Evidence:** `{ev.get('redacted_request')}` → **Response:** `{ev.get('response_summary')}`"
                )

        a1, a2, a3 = st.columns(3)
        if a1.button("💡 Explain"):
            try:
                job_service.explain_finding(fid)
                _set_flash("success", "AI triage explanation updated.")
                st.rerun()
            except Exception as exc:
                st.error(f"Explain failed: {exc}")
        if a2.button("🎯 Test in Lab", help="Runs live Target Lab or Website URL exploit verification when applicable."):
            try:
                res = job_service.verify_finding(fid)
                level = "success" if res["status"] == "CONFIRMED" else "info"
                _set_flash(level, f"Lab / Red-Team Result ({res['status']}): {res['summary']}")
                st.rerun()
            except Exception as exc:
                st.error(f"Verification failed: {exc}")
        if a3.button("🩹 Generate Patch"):
            try:
                patch = job_service.propose_patch(fid)
                if patch.get("advisory_only"):
                    _set_flash(
                        "info",
                        f"Advisory patch `{patch['patch_id']}` generated! Review and apply the recommended diff in your codebase.",
                    )
                else:
                    level = "success" if patch["status"] == "PROPOSED" else "warning"
                    _set_flash(level, f"Patch `{patch['patch_id']}` generated (status={patch['status']}).")
                st.session_state._pending_screen = SCREENS[5]
                st.session_state._pz_scroll_top = True
                st.rerun()
            except Exception as exc:
                st.error(f"Patch generation failed: {exc}")

        proj = _active_project()
        if proj and proj["source_type"] not in {"local_lab", "website_url"}:
            st.caption(
                "Note: Live **Test in Lab** probes target the running Local Target Lab or Website URL. "
                "For static GitHub/ZIP repositories, use **🩹 Generate Patch** → **Apply to Workspace** → **Verify Gates**."
            )


# ---------------------------------------------------------------------------
# 6. Patch Review
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[5]:
    st.header("6. Patch Review")
    job = _active_job()
    patches = store.list_patches(job["job_id"]) if job else []
    if not patches:
        st.info("No patch proposals yet. Run `ASSISTED_FIX` or click **Generate Patch** in Finding Detail.")
    else:
        for p in reversed(patches):
            is_advisory = bool(p.get("advisory_only"))
            is_active_patch = p["status"] in {"PROPOSED", "APPLIED", "VERIFIED"} or (is_advisory and p["status"] != "REJECTED")
            badge_label = "ADVISORY (Remediation Guide)" if is_advisory else p["status"]
            with st.expander(f"Patch {p['patch_id']} — Status: {badge_label} (Attempt #{p['attempt_no']})", expanded=is_active_patch):
                if is_advisory:
                    st.info(
                        "Black-box Website URL scan: PatchZero has no access to the remote site's source files, "
                        "so it cannot edit specific files. Apply this Before/After fix guide in whichever route, template, or server config serves the endpoint below."
                    )
                    linked_finding = store.get_finding(p["finding_id"]) or {}
                    f_loc = linked_finding.get("location") or {}
                    ep_method = f_loc.get("method") or "GET"
                    ep_url = f_loc.get("url") or "Target URL"
                    ep_param = f_loc.get("parameter")
                    ep_display = f"`{ep_method} {ep_url}`" + (f" (parameter: `{ep_param}`)" if ep_param else "")
                    st.markdown(f"**Target Endpoint:** {ep_display}")
                    st.markdown("**Scope:** `Remote URL endpoint (no local source files)`")
                st.markdown(f"**Rationale:** {p.get('rationale')}")
                if p.get("expected_security_property"):
                    st.markdown(f"**Expected Security Property:** {p.get('expected_security_property')}")
                if p.get("assumptions"):
                    st.markdown("**Implementation Notes / Assumptions:** " + "; ".join(str(a) for a in p["assumptions"]))
                if not is_advisory:
                    st.markdown(f"**Changed Files:** `{', '.join(p.get('changed_files') or [])}`")
                else:
                    st.markdown("**Recommended Fix / Betterment Pattern:**")
                st.code(p.get("unified_diff") or "(No diff generated)", language="diff")

                can_apply = (not is_advisory) and p["status"] in {"PROPOSED", "ROLLED_BACK"} and bool(p.get("unified_diff"))
                can_verify = (not is_advisory) and p["status"] == "APPLIED"
                can_reject = p["status"] not in {"REJECTED", "ROLLED_BACK"}

                c1, c2, c3, c4, c5 = st.columns(5)
                if c1.button(
                    "Apply to Workspace",
                    key=f"app_{p['patch_id']}",
                    type="primary" if can_apply else "secondary",
                    disabled=not can_apply,
                ):
                    try:
                        job_service.apply_patch(p["patch_id"])
                        _set_flash(
                            "success",
                            f"Patch `{p['patch_id']}` applied to disposable workspace! Next, click **Verify Gates**.",
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Apply failed: {exc}")
                if c2.button("Verify Gates", key=f"vg_{p['patch_id']}", disabled=not can_verify):
                    try:
                        ver = job_service.verify_patch(p["patch_id"])
                        level = "success" if ver["final_status"] == "VERIFIED" else "warning"
                        _set_flash(
                            level,
                            f"Verification `{ver['final_status']}` — Security: `{ver['reattack_status']}`, Build: `{ver['build_status']}`.",
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Verify failed: {exc}")
                if c3.button("Generate Again", key=f"regen_{p['patch_id']}"):
                    try:
                        new_p = job_service.regenerate_patch(p["patch_id"])
                        _set_flash("success", f"Regenerated patch `{new_p['patch_id']}` (status={new_p['status']}).")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Regenerate failed: {exc}")
                if c4.button("Reject / Rollback", key=f"rej_{p['patch_id']}", disabled=not can_reject):
                    try:
                        if p["status"] in {"APPLIED", "VERIFIED"}:
                            job_service.rollback_patch(p["patch_id"])
                        job_service.reject_patch(p["patch_id"])
                        _set_flash("warning", f"Patch `{p['patch_id']}` rejected / rolled back.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Rollback/Reject failed: {exc}")
                c5.download_button(
                    "Download Fix Guide" if is_advisory else "Download .diff",
                    data=p.get("unified_diff") or "",
                    file_name=f"{p['patch_id']}-guide.txt" if is_advisory else f"{p['patch_id']}.diff",
                    mime="text/plain",
                    key=f"dl_{p['patch_id']}",
                )

                if p["status"] in {"APPLIED", "VERIFIED"} and p.get("changed_files"):
                    with st.expander("📄 Inspect Updated File(s) in Disposable Workspace", expanded=False):
                        for rel_f in p["changed_files"]:
                            try:
                                content = job_service.read_workspace_file(job["job_id"], rel_f)
                                st.caption(f"Workspace path: `{job.get('workspace_root')}/{rel_f}`")
                                st.code(content, language=Path(rel_f).suffix.lstrip(".") or "text")
                            except Exception as exc:
                                st.warning(f"Could not read {rel_f}: {exc}")

    proj = _active_project()
    if (
        job
        and proj
        and proj.get("source_type") != "website_url"
        and job.get("workspace_root")
        and Path(job["workspace_root"]).is_dir()
    ):
        st.divider()
        st.subheader("Workspace Actions (Re-Scan, Export & GitHub Push)")
        from app.core.patches.workspace import compute_tree_checksums
        ws_has_changes = True
        if proj and Path(proj["original_snapshot"]).is_dir():
            ws_has_changes = compute_tree_checksums(Path(job["workspace_root"])) != compute_tree_checksums(Path(proj["original_snapshot"]))

        if not ws_has_changes:
            st.warning(
                "No patches have been applied to this workspace yet. Click **Apply to Workspace** on a `PROPOSED` patch above before re-scanning or pushing to GitHub."
            )
        st.caption(f"Active disposable workspace: `{job['workspace_root']}` (original snapshot remains untouched).")

        wa1, wa2 = st.columns(2)
        if wa1.button("🔄 Re-Scan Patched Workspace", type="primary", disabled=not ws_has_changes):
            try:
                new_job = job_service.rescan_workspace(
                    job["job_id"],
                    timeout_seconds=int(st.session_state.scan_timeout),
                )
                remaining = len(store.get_findings(new_job["job_id"]))
                st.session_state.active_job_id = new_job["job_id"]
                _set_flash(
                    "success" if remaining == 0 else "info",
                    f"Re-scanned patched workspace as `{new_job['job_id']}`: **{remaining}** remaining finding(s).",
                )
                st.session_state._pending_screen = SCREENS[3]
                st.session_state._pz_scroll_top = True
                st.rerun()
            except Exception as exc:
                st.error(f"Workspace re-scan failed: {exc}")

        try:
            zip_bytes = job_service.export_workspace_zip(job["job_id"])
            wa2.download_button(
                "📦 Download Patched Project (.zip)",
                data=zip_bytes,
                file_name=f"patchzero-patched-{job['job_id']}.zip",
                mime="application/zip",
            )
        except Exception as exc:
            wa2.warning(f"Export unavailable: {exc}")

        if proj and proj["source_type"] == "github":
            with st.expander("🚀 Commit & Push Patched Code to GitHub", expanded=True):
                push_choice = st.radio(
                    "GitHub Push Option",
                    [
                        "Push directly to main branch",
                        "Create branch & Pull Request",
                    ],
                    horizontal=True,
                    key="gh_push_mode",
                )
                is_direct = push_choice.startswith("Push directly")
                if is_direct:
                    gh_branch = st.text_input(
                        "Target Branch",
                        value="main",
                        key="gh_direct_branch",
                    )
                    gh_base = gh_branch
                    gh_pr_title = ""
                else:
                    col_b1, col_b2 = st.columns(2)
                    gh_branch = col_b1.text_input(
                        "New / Feature Branch Name",
                        value="patchzero-fixes",
                        key="gh_push_branch",
                    )
                    gh_base = col_b2.text_input(
                        "Base Branch (PR target)",
                        value="main",
                        key="gh_push_base",
                    )
                    gh_pr_title = st.text_input(
                        "Pull Request Title",
                        value="Apply verified PatchZero security fixes",
                        key="gh_pr_title",
                    )

                gh_msg = st.text_input(
                    "Commit Message",
                    value="Apply verified PatchZero security fixes",
                    key="gh_push_msg",
                )
                gh_confirm = st.checkbox(
                    f"I confirm committing and pushing the patched workspace to `{proj['source_ref_redacted']}`",
                    value=False,
                    key="gh_push_confirm",
                )
                btn_label = (
                    f"Commit & Push Directly to `{gh_branch.strip() or 'main'}`"
                    if is_direct
                    else f"Push Branch `{gh_branch.strip() or 'patchzero-fixes'}` & Prepare Pull Request"
                )
                if st.button(btn_label, disabled=(not gh_confirm or not ws_has_changes), key="gh_push_btn"):
                    try:
                        res = job_service.push_workspace_to_github(
                            job["job_id"],
                            branch=gh_branch,
                            commit_message=gh_msg,
                            push_mode="direct" if is_direct else "branch_pr",
                            base_branch=gh_base,
                            pr_title=gh_pr_title or gh_msg,
                        )
                        level = "success" if res.get("pushed") else "info"
                        _set_section_flash("gh_push", level, res.get("message", "GitHub push finished."))
                        st.rerun()
                    except Exception as exc:
                        st.error(f"GitHub push failed: {exc}")
                _render_section_flash("gh_push")


# ---------------------------------------------------------------------------
# 7. Verification Result
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[6]:
    st.header("7. Verification Result")
    job = _active_job()
    if not job:
        st.info("No active job.")
    else:
        patches = store.list_patches(job["job_id"])
        for p in patches:
            if p["status"] == "APPLIED":
                if st.button(f"✅ Run Verification Gates for {p['patch_id']}", key=f"ver_{p['patch_id']}"):
                    ver = job_service.verify_patch(p["patch_id"])
                    _set_flash(
                        "success" if ver["final_status"] == "VERIFIED" else "warning",
                        f"Verification `{ver['final_status']}` for patch `{p['patch_id']}`.",
                    )
                    st.rerun()

        vers = store.list_verifications(job["job_id"])
        if not vers:
            st.info("No verifications executed yet.")
        else:
            for v in reversed(vers):
                st.subheader(f"Patch `{v['patch_id']}` → Final Status: `{v['final_status']}`")
                c1, c2, c3 = st.columns(3)
                c1.metric("Security Re-Check", v["reattack_status"])
                c2.metric("Syntax / Build", v["build_status"])
                ts = v.get("test_summary") or {}
                reg_label = (
                    "SKIPPED (no project tests)"
                    if (v.get("metadata") or {}).get("regression_skipped_no_tests")
                    else f"{ts.get('passed', 0)} passed / {ts.get('failed', 0)} failed"
                )
                c3.metric("Regression Suite", reg_label)
                st.table(v.get("gates_json") or [])


# ---------------------------------------------------------------------------
# 8. Reports / History
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[7]:
    st.header("8. Reports / History")
    jobs = store.list_jobs()
    if not jobs:
        st.info("No completed or historical jobs found.")
    else:
        job_ids = [j["job_id"] for j in jobs]
        chosen_jid = st.selectbox("Select Historical Job", job_ids)
        job = store.get_job(chosen_jid)
        proj = store.get_project(job["project_id"]) if job else None
        if job and proj:
            findings = store.get_findings(chosen_jid)
            patches = store.list_patches(chosen_jid)
            vers = store.list_verifications(chosen_jid)
            events = store.get_events(chosen_jid, limit=500)
            report_data = build_json_report(
                project=proj,
                job=job,
                findings=findings,
                patches=patches,
                verifications=vers,
                events=events,
            )
            metrics = report_data["metrics"]
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total Findings", metrics["total_findings"])
            m2.metric("Confirmed", metrics["confirmed_count"])
            m3.metric("Verified Patches", metrics["patches_verified"])
            m4.metric("Verified Patch Rate", f"{metrics['verified_patch_rate'] * 100:.0f}%")

            d1, d2 = st.columns(2)
            d1.download_button(
                "📥 Download JSON Report",
                data=json.dumps(report_data, indent=2, default=str),
                file_name=f"patchzero-report-{chosen_jid}.json",
                mime="application/json",
            )
            d2.download_button(
                "📥 Download HTML Report",
                data=build_html_report(report_data),
                file_name=f"patchzero-report-{chosen_jid}.html",
                mime="text/html",
            )
            st.json(metrics)


# ---------------------------------------------------------------------------
# 9. Settings / Safety
# ---------------------------------------------------------------------------
elif selected_screen == SCREENS[8]:
    st.header("9. Settings / Safety & Health")

    st.subheader("LLM Provider Configuration (Auto-Fetched from .env — Never Saved to DB)")
    from dotenv import dotenv_values
    repo_env_path = job_service.repo_root / ".env"
    if repo_env_path.is_file():
        for k, v in dotenv_values(repo_env_path).items():
            if v and not os.environ.get(k, "").strip():
                os.environ[k] = v
    from app.agents.llm_provider import (
        LLMProviderError,
        MockLLMProvider,
        OpenAICompatibleLLMProvider,
        PROVIDER_PRESETS,
        resolve_provider_settings,
    )

    provider_choices = ["mock", "groq", "gemini"]
    fallback_choices = ["none", "gemini", "groq", "mock"]

    cur_prov = os.environ.get("PATCHZERO_LLM_PROVIDER", "mock").strip().lower()
    if cur_prov not in provider_choices:
        cur_prov = "mock"

    cur_fb = os.environ.get("PATCHZERO_LLM_FALLBACK_PROVIDER", "none").strip().lower()
    if cur_fb not in fallback_choices:
        cur_fb = "none"

    d1, d2 = st.columns(2)
    prov = d1.selectbox("Primary Provider", provider_choices, index=provider_choices.index(cur_prov))
    fallback_prov = d2.selectbox(
        "Fallback Provider (Auto-Switch on Failure/Rate-Limit)",
        fallback_choices,
        index=fallback_choices.index(cur_fb),
    )

    # Fetch keys, model, and base URL directly from .env / environment for the selected provider
    resolved_primary = resolve_provider_settings(prov)
    groq_ok = bool(resolve_provider_settings("groq")["api_key"])
    gemini_ok = bool(resolve_provider_settings("gemini")["api_key"])
    st.caption(
        f"`.env` Keys Detected — Groq: `{'configured' if groq_ok else 'not set'}` | "
        f"Gemini: `{'configured' if gemini_ok else 'not set'}`"
    )

    # Auto-activate dropdown selection immediately when .env already holds the key (no typing needed)
    if prov == "mock" or resolved_primary["api_key"]:
        os.environ["PATCHZERO_LLM_PROVIDER"] = prov
    if fallback_prov in {"none", "mock"} or resolve_provider_settings(fallback_prov)["api_key"]:
        os.environ["PATCHZERO_LLM_FALLBACK_PROVIDER"] = fallback_prov

    if prov == "mock":
        model = resolved_primary["model"]
        base_url = ""
        api_key = ""
        st.info("Offline `mock` mode selected (no API key needed).")
    else:
        model = st.text_input("Model Name (from .env)", value=resolved_primary["model"], key=f"llm_model_{prov}")
        base_url = st.text_input("Base URL (from .env)", value=resolved_primary["base_url"], key=f"llm_base_{prov}")
        api_key = st.text_input(
            f"API Key override (optional — `.env` status: {'configured' if resolved_primary['api_key'] else 'not set'})",
            value="",
            type="password",
            key=f"llm_key_{prov}",
        )

    btn_apply, btn_test = st.columns(2)
    if btn_apply.button("Apply LLM Settings"):
        effective_key = api_key.strip() or resolved_primary["api_key"]
        if prov != "mock" and not effective_key:
            key_var = PROVIDER_PRESETS[prov]["key_env"]
            st.error(f"API key is missing for `{prov}`. Add `{key_var}` to `.env` or enter it above.")
        else:
            os.environ["PATCHZERO_LLM_PROVIDER"] = prov
            os.environ["PATCHZERO_LLM_FALLBACK_PROVIDER"] = fallback_prov
            if prov in PROVIDER_PRESETS:
                preset = PROVIDER_PRESETS[prov]
                os.environ[preset["model_env"]] = model.strip() or preset["default_model"]
                os.environ[preset["base_url_env"]] = base_url.strip() or preset["default_base_url"]
                if api_key.strip():
                    os.environ[preset["key_env"]] = api_key.strip()
            st.success(f"Active LLM: primary=`{prov}` ({model}), fallback=`{fallback_prov}`.")

    if btn_test.button("🔌 Test LLM Connection"):
        for role_label, target_name in [("Primary", prov), ("Fallback", fallback_prov)]:
            if role_label == "Fallback" and target_name in {"none", prov}:
                continue
            try:
                if target_name == "mock":
                    m_prov = MockLLMProvider()
                    st.info(f"{role_label}: offline `{m_prov.provider_name}` ({m_prov.model_name}) ready.")
                else:
                    cfg = resolve_provider_settings(target_name)
                    eff_key = (api_key.strip() if role_label == "Primary" else "") or cfg["api_key"]
                    eff_model = (model.strip() if role_label == "Primary" else "") or cfg["model"]
                    eff_base = (base_url.strip() if role_label == "Primary" else "") or cfg["base_url"]
                    client = OpenAICompatibleLLMProvider(
                        api_key=eff_key,
                        model_name=eff_model,
                        base_url=eff_base,
                        provider_label=target_name,
                    )
                    res = client.test_connection()
                    st.success(f"{role_label} (`{target_name}`) connected to `{res['model']}` at `{res['base_url']}`.")
            except LLMProviderError as exc:
                st.error(f"{role_label} (`{target_name}`) failed: {exc}")
                if target_name != "mock" and "HTTP 404" in str(exc):
                    try:
                        models = client.list_models()
                        if models:
                            st.info(f"Available `{target_name}` models: `" + "`, `".join(models[:20]) + "`")
                    except Exception:
                        pass

    health = job_service.health_status()
    st.subheader("System Health Check")
    st.json(health)

    st.subheader("Safety & Sandbox Policy")
    st.markdown(
        """
        - **Original Source Immutability:** Original uploaded projects and Target Lab files are never modified.
        - **Disposable Patch Workspaces:** All diffs are validated for path containment, protected files, and secrets before applying to a copy.
        - **Red-Team & DAST Scope Enforcement:** Dynamic probes block private/loopback/metadata IPs unless local lab mode is explicitly enabled.
        - **API Key Protection:** LLM keys are kept in environment variables only and never stored in SQLite or returned to the UI.
        """
    )
    if st.button("🧹 Clean Up Temporary Patch Workspaces"):
        ws_dir = artifacts_root / "workspaces"
        if ws_dir.exists():
            shutil.rmtree(ws_dir, ignore_errors=True)
        st.success("Temporary patch workspaces cleaned up.")
