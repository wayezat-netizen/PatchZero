# Member 2 — Static Analysis and Findings

## Run

From the repository root:

```powershell
pip install -e ".[dev,analysis]"
python -m app.analyzers scan app/target_lab --project-id patchzero-lab --job-id local-scan --benchmark app/data/benchmark/manifest.yaml
```

The command prints a JSON report with the project profile, normalized findings
(prioritized by severity and confidence with credentials redacted), per-analyzer status,
language coverage, and optional benchmark detection summary. A scan can still produce a
report when one executable is missing; its status is `UNAVAILABLE`. The process exits `2`
only when no configured analyzer completed.

Coverage includes eligible files, the unique files actually scanned, and the
analyzed/eligible ratio for each language and compatible analyzer.

Run the bundled Semgrep rule tests (Python, HTML/Jinja2, JS, and requirements fixtures,
including negative `ok` cases) with:

```powershell
python scripts/test_semgrep_rules.py
```

Run the module unit/integration tests and full project tests with:

```powershell
pytest app/tests/unit/test_member2_profiler.py app/tests/unit/test_member2_findings.py app/tests/integration/test_member2_analyzers.py -q
pytest -q
```

## Interfaces and behavior

- `AnalyzerAdapter` defines availability, scan, and health-check operations in `app/analyzers/base.py`.
- `SemgrepAdapter` uses local YAML rules (`patchzero_lab.yaml`, `patchzero_js_ts.yaml`) and Semgrep JSON output.
- `BanditAdapter` runs only when Python files are present and consumes Bandit's JSON output.
- Both adapters resolve executables from `PATH` or the active Python environment's script directory and report distinct tool errors (`TOOL_UNAVAILABLE`, `TIMEOUT`, `INVALID_OUTPUT`, etc.).
- The profiler (`app/core/profiler/project_profiler.py`) reads file names and bounded text snippets only. It never imports or executes scanned project code; test-command hints are suggestions only.
- Canonical `Finding` and `Evidence` fields follow Sections 11.3–11.4 of the master specification. Raw tool output, version, and redacted source excerpts remain attached as evidence.
- Duplicate findings merge only when rule ID, file, line range, and CWEs all match; separate tool evidence is retained on the merged object.
- Every static finding starts with `CANDIDATE`. This module performs no exploit confirmation and applies no patches.

## Coverage limits

The shipped custom Semgrep rules target Python lab CWE patterns (`V01`–`V17`), HTML/Jinja2
`| safe` templates (`V03`, `V04`), pinned lab manifests (`V18`), and core JS/TS patterns
(`eval`, `innerHTML`/`dangerouslySetInnerHTML`, `child_process.exec`, hardcoded secrets).
Bandit is supplementary and Python-only. Other recognized languages (e.g., C/C++, Java, Go)
are reported as `NOT_ANALYZED`. A successful CLI exit does not establish that every file
parsed or that the project is secure.
