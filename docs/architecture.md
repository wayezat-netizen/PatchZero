# PatchZero Architecture — Member 1 Target Lab & Benchmark

This document summarizes the Member 1 module boundaries and integration points with Members 2, 3, and 4 per the PatchZero Master Technical Specification.

## Member 1 Scope

- **`app/target_lab/`**: Standalone, intentionally vulnerable Flask + SQLite web portal.
  - `app.py`: Application factory `create_app()` and local development runner (`python -m app.target_lab.app`).
  - `config.py`: `LabConfig` and `is_lab_mode_enabled()` / `is_production_env()` safety guards.
  - `database.py`: Deterministic SQLite schema, seed data (`admin`, `alice`, `bob`, items, comments, notes), and filesystem reset helpers.
  - `reset.py`: Deterministic CLI reset command (`python -m app.target_lab.reset`).
  - `vulnerable_routes/`: One isolated blueprint/module per vulnerability class (`V01`–`V17`), plus `portal_routes.py` and `lab_hooks.py`.
  - `requirements-lab.txt`: Controlled outdated dependency manifest (`V18`, CWE-1104), never installed in runtime.
- **`app/data/benchmark/`**:
  - `manifest.yaml`: Master catalog of all 18 isolated cases (`V01`–`V18`) with CWE/OWASP mappings, exact file/line targets, safe proofs, fix expectations, and test references.
  - `cases/V01.yaml`–`V18.yaml`: Per-case YAML files synchronized with `manifest.yaml`.
- **`app/tests/`**:
  - `regression/test_normal_features.py`: Normal portal functionality regression suite.
  - `security/test_lab_vulnerabilities.py`: Bounded, non-destructive proof tests for `V01`–`V18`.
  - `unit/` & `integration/`: Lab-mode guard tests, reset/seeding tests, and manifest integrity tests.

## Integration Contracts for Other Members

- **Member 2 (Static Analysis & Findings)**: Scan `app/target_lab/` with Semgrep/Bandit rules and map findings against `app/data/benchmark/manifest.yaml` (`case_id`, `cwe_id`, `vulnerable_file`, `vulnerable_lines`).
- **Member 3 (Red Team, Blue Team, Verifier)**:
  - Reset lab state before runs via `python -m app.target_lab.reset` or `POST /_lab/reset` (lab mode only).
  - Run bounded Red-Team proofs against `http://127.0.0.1:5001` using the routes in `docs/lab-routes.md`.
  - Verify Blue-Team patches in a disposable working copy by running `pytest app/tests/regression/` (must pass) and `app/tests/security/` (relevant proof must fail after fix).
- **Member 4 (UI, Intake, API, Release)**: Package `app/target_lab/` or point local scan intake at the lab directory; never expose `/_lab/*` hooks in production mode.
