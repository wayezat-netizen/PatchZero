# Connect PatchZero to PatchZeroHub

PatchZero (`app/hub_api.py`) acts as PatchZeroHub's sole static scanning, fix-generation, and whole-file static verification engine.

## Endpoints

All `/api/v1/hub/*` routes require `Authorization: Bearer <PATCHZERO_HUB_API_KEY>`:

- `GET /api/v1/health` — readiness check (`configured`, `modelConfigured`, active `analyzers`, `runtimeSandbox: false`, `runtimeLabel: "not runtime tested"`).
- `POST /api/v1/hub/scan` — scans submitted snapshot files in an ephemeral temp directory using PatchZero's `AnalyzerOrchestrator` (Semgrep + Bandit when installed on the host, plus PatchZero's non-executing built-in AST/pattern analyzer). Never executes code from the repo.
- `POST /api/v1/hub/suggest` — proposes a fix (deterministic repo-agnostic patcher or optional configured LLM) and **only returns it** if the whole patched file parses, a re-scan no longer reports the target issue, and zero new issues appear. Otherwise returns `supported: false, explanation: "No safe automatic fix"`.
- `POST /api/v1/hub/verify` — validates an original/patched file pair with the same whole-file parse + re-scan + regression gate, labeled `"not runtime tested"`.

## Local single-command startup

From `PatchZeroHub`, configure `PYTHON_AI_URL`, `PYTHON_AI_API_KEY`, `PATCHZERO_LOCAL_AI_REPO`, and `PATCHZERO_LOCAL_AI_PYTHON` in `backend/.env` (optionally `PATCHZERO_LOCAL_MODEL_SERVER` and `PATCHZERO_LOCAL_MODEL_FILE`), then run:

```powershell
npm run dev
```

Or run PatchZero standalone:

```powershell
python -m pip install -r requirements-hub-api.txt
$env:PATCHZERO_HUB_API_KEY="<32+ char shared secret>"
python -m uvicorn app.hub_api:app --host 127.0.0.1 --port 8765
```

## Hosting in production

Deploy `PatchZero` to a Linux Python 3.11+ service (Railway, Render, Fly.io, Cloud Run, or a VM):

1. Install `requirements-hub-api.txt` (and optionally `bandit` and `semgrep` in the container).
2. Run `python -m uvicorn app.hub_api:app --host 0.0.0.0 --port $PORT`.
3. Set `PATCHZERO_HUB_API_KEY` (32+ chars) and optional `PATCHZERO_HUB_MODEL_BASE_URL` / `PATCHZERO_HUB_MODEL_ID` / `PATCHZERO_HUB_MODEL_API_KEY`.
4. Point PatchZeroHub's `PYTHON_AI_URL=https://<patchzero-host>/api/v1/hub/suggest` (or `PATCHZERO_ENGINE_URL`) and `PYTHON_AI_API_KEY` at the hosted HTTPS service.

Untrusted repository code and tests are never executed by `hub_api.py`; all checks are labeled `not runtime tested`.

## Verification

```powershell
python -m pytest --noconftest app/tests/test_hub_api_contract.py app/tests/unit/test_member3_patches.py app/tests/unit/test_member2_findings.py app/tests/unit/test_member2_profiler.py -v
```
