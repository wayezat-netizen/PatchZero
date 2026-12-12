# PatchZero — Autonomous Red-Team & Self-Healing Developer Security Platform

PatchZero is an AI-assisted developer security platform prototype built per the PatchZero Master Technical Specification. It ingests local target lab snapshots, ZIP archives, selected source files, public GitHub repositories, or authorized website URLs; performs SAST (`Semgrep`, `Bandit`) and bounded Web DAST (`web_dast`); runs LangGraph-orchestrated Triage, Red-Team verification, Blue-Team unified-diff patching in disposable workspaces, and independent multi-gate verification with deterministic rollback.

> **Safety Notice:** `app/target_lab` is an **intentionally vulnerable local Flask/SQLite lab**. Never expose it to public networks or run it with `PATCHZERO_ENV=production`. Test-only hooks (`/_lab/*`) are disabled automatically when `PATCHZERO_LAB_MODE` is false or `PATCHZERO_ENV=production`.

## Quick Start (Windows PowerShell)

```powershell
# 1. Setup virtual environment, dependencies, .env, and lab DB
.\scripts\setup.ps1

# 2. Run the full test suite (unit, integration, regression, security)
.\.venv\Scripts\python.exe -m pytest -v

# 3. Launch the 9-screen Streamlit Developer Security Console
.\scripts\run_ui.ps1

# 4. Optional: Launch FastAPI /api/v1 Swagger backend (http://127.0.0.1:8000/docs)
.\scripts\run_api.ps1

# 5. Optional: Run the standalone intentionally vulnerable Flask lab (http://127.0.0.1:5001)
.\.venv\Scripts\python.exe -m app.target_lab.app
```

## PatchZeroHub integration

Use the [PatchZeroHub API setup guide](docs/HUB_API.md) to connect the Hub's Fix Review screen to the standalone patch suggestion service.

## Platform Capabilities Implemented

- **Target Lab & Benchmark (`app/target_lab/`, `app/data/benchmark/`)**: Flask + SQLite portal with 18 isolated vulnerability cases (`V01`–`V18`), deterministic reset CLI (`python -m app.target_lab.reset`), normal-feature regression suite, and bounded security proofs.
- **Project Profiling & Static Analysis (`app/core/profiler/`, `app/analyzers/`)**: Non-executing language/framework/manifest inventory, timed `SemgrepAdapter` + `BanditAdapter`, custom Python/HTML/JS/TS rules, secret redaction, canonical `Finding`/`Evidence` normalization, and per-language coverage reporting.
- **Website URL Black-Box DAST (`app/analyzers/web_dast.py`)**: Scope-enforced passive discovery and checks (headers, cookie flags, CORS, traceback leakage, POST form CSRF) plus optional bounded active GET probes (reflected XSS, open redirect), blocking private/loopback/metadata IPs unless local lab mode is enabled.
- **AI Agents & Verification Loop (`app/agents/`, `app/core/patches/`, `app/core/verification/`)**:
  - Replaceable `LLMProvider` (`MockLLMProvider` offline mode + `OpenAICompatibleLLMProvider` via env/Settings).
  - Bounded Red-Team probes for 16 lab cases (`V01`–`V15`, `V17`) against isolated lab instances.
  - Blue-Team minimal unified-diff generation with path containment, protected-file, and secret-injection validation inside disposable `PatchWorkspace` copies (original files verified untouched via SHA-256).
  - Independent `PatchVerifier` supporting both Target Lab proof re-check + regression and general external repositories (syntax check, SAST re-scan verification, and auto-discovered project pytest suite).
- **Dashboard, Intake, API & Reports (`app/ui/Home.py`, `app/core/intake/`, `app/api/`, `app/core/reporting/`)**: Safe ZIP/files/GitHub/URL/lab intake, SQLite persistence, live Battle Log streaming, 9-screen Streamlit console, FastAPI `/api/v1` endpoints, and XSS-safe JSON/HTML reports.

## Known Limitations

- Offline `MockLLMProvider` covers deterministic patch patterns for key lab cases and common single-file CWEs; arbitrary complex codebases require configuring a hosted OpenAI-compatible LLM provider in **9. Settings / Safety** or `.env`.
- External repository verification discovers Python `pytest` suites automatically; repositories with no tests mark the regression gate as `SKIPPED` rather than falsely claiming regression pass.
- Red-Team runtime exploit probes target the controlled lab routes; static-only external repositories are verified via SAST re-scan + project tests unless an authorized running URL is also assessed.
