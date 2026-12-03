# PatchZero — Target Lab & Benchmark (Member 1)

PatchZero is an AI-assisted developer security platform prototype. This repository currently provides **Member 1's Target Application, Benchmark Manifest, and Regression/Security Test Suite** per the PatchZero Master Technical Specification.

> **Safety Notice:** `app/target_lab` is an **intentionally vulnerable local Flask/SQLite lab**. Never expose it to public networks or run it with `PATCHZERO_ENV=production`. Test-only hooks (`/_lab/*`) are disabled automatically when `PATCHZERO_LAB_MODE` is false or `PATCHZERO_ENV=production`.

## Quick Start (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
copy .env.example .env

# Reset / seed the deterministic lab database
python -m app.target_lab.reset

# Run the intentionally vulnerable Flask lab (http://127.0.0.1:5001)
python -m app.target_lab.app

# Run the full test suite (unit, integration, regression, security)
pytest -q
```

## Quick Start (Bash / Linux / macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env

python -m app.target_lab.reset
python -m app.target_lab.app
pytest -q
```

## Member 1 Deliverables Included

- **Target Lab App (`app/target_lab/`)**: Flask + SQLite portal with registration, login/logout, user dashboard, item search, feedback comments, file download/upload, user notes, profile updates, diagnostics, and admin panel.
- **18 Isolated Vulnerability Cases (`V01`–`V18`)**: Mapped to CWE IDs in `app/target_lab/vulnerable_routes/` and cataloged in `app/data/benchmark/manifest.yaml` and `app/data/benchmark/cases/`.
- **Deterministic Reset & Seed (`app/target_lab/reset.py`, `scripts/reset_lab.ps1`, `scripts/reset_lab.sh`)**: Restores SQLite tables, sample files, and clean upload directory.
- **Test Suites (`app/tests/`)**:
  - `regression/test_normal_features.py`: Baseline normal-behavior regression suite.
  - `security/test_lab_vulnerabilities.py`: Safe, bounded lab-only verification proofs for all 18 cases (`V01`–`V18`).
  - `unit/` & `integration/`: Lab mode guards, database seeding/reset, and manifest schema validation.
- **Documentation (`docs/`)**: Route contract (`docs/lab-routes.md`), architecture overview (`docs/architecture.md`), and sprint status (`docs/sprint-status.md`).

## Known Limitations

- Member 2 (Semgrep/Bandit analyzers & Finding normalizer), Member 3 (LangGraph Red/Blue/Verifier agents), and Member 4 (Streamlit dashboard & FastAPI platform API) modules are intentionally not implemented in this Member 1 scope.
- Lab vulnerability tests verify the *vulnerable baseline* in local test mode; once Member 3's patching pipeline runs on a disposable copy, `regression` must remain green while `security` tests verify the fix.
