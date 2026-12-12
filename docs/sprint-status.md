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

- Member 2 (Static Analysis & Findings): Implemented locally; Semgrep/Bandit adapters, Python/HTML/JS rules, profiler, canonical finding normalizer, Web DAST (`app/analyzers/web_dast.py`), and coverage report are in `app/analyzers/` and `app/core/`.
- Member 3 (AI Agents, Patching & Verification): Implemented locally; LangGraph state graph with live event/stage callbacks, replaceable LLM provider (`MockLLMProvider` with deterministic lab + general CWE diffs and `OpenAICompatibleLLMProvider`), Planner/Triage, bounded Red-Team lab verifier (16 lab probes), Blue-Team unified-diff patcher, disposable `PatchWorkspace` with persistent rollback, and generalized `PatchVerifier` (Lab + SAST re-scan + external pytest discovery) are in `app/agents/`, `app/core/patches/`, and `app/core/verification/`.
- Member 4 (Dashboard UI, Intake, FastAPI & Release Integration): Implemented locally; safe ZIP/files/GitHub/URL/lab intake (`app/core/intake/`), SQLite store (`app/core/storage.py`), JSON/HTML reporting (`app/core/reporting/`), background `JobService` (`app/core/orchestrator/`), FastAPI `/api/v1` (`app/api/`, `app/main.py`), 9-screen Streamlit console (`app/ui/Home.py`) with configurable Scan Config, Patch Review (Apply/Verify/Regenerate/Reject), and Settings, plus setup/run scripts, `docs/api-contract.md`, and `docs/demo-runbook.md`.
