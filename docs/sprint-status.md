# PatchZero Sprint Status

## Member 1 — Target Application & Benchmark (Complete)

| Deliverable | Status | Location |
|-------------|--------|----------|
| Flask/SQLite Portal (register, login, dashboard, search, comments, download, upload, profile, notes, admin) | Complete | `app/target_lab/` |
| 18 Isolated Vulnerability Cases (`V01`–`V18`) with CWE mapping | Complete | `app/target_lab/vulnerable_routes/`, `app/target_lab/requirements-lab.txt` |
| Benchmark Manifest & Per-Case YAML Specs | Complete | `app/data/benchmark/manifest.yaml`, `app/data/benchmark/cases/` |
| Deterministic Reset / Seed CLI & Scripts | Complete | `app/target_lab/reset.py`, `scripts/reset_lab.ps1`, `scripts/reset_lab.sh` |
| Lab-Mode-Only Test Hooks (`/_lab/*` guarded against production) | Complete | `app/target_lab/vulnerable_routes/lab_hooks.py`, `app/target_lab/config.py` |
| Baseline Normal-Feature Regression Suite | Complete | `app/tests/regression/test_normal_features.py` |
| Bounded Lab Security Proof Suite (`V01`–`V18`) | Complete | `app/tests/security/test_lab_vulnerabilities.py` |
| Unit & Integration Tests (Lab guards, reset, manifest integrity) | Complete | `app/tests/unit/`, `app/tests/integration/` |

## Other Workstreams (Out of Member 1 Scope)

- Member 2 (Static Analysis & Findings): Not yet merged.
- Member 3 (AI Agents, Patching & Verification): Not yet merged.
- Member 4 (Dashboard UI, Intake, FastAPI & Release Integration): Not yet merged.
