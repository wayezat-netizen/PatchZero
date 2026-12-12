# PatchZero Demo Runbook (3–5 Minute Presentation)

## Prerequisites
1. Ensure `.venv` is activated or use `.\.venv\Scripts\python.exe`.
2. Ensure `.env` exists (`Copy-Item .env.example .env`).

## Step 1: Launch Services
- **Terminal 1 (Streamlit UI):**
  ```powershell
  .\.venv\Scripts\python.exe -m streamlit run app/ui/Home.py
  ```
- **Terminal 2 (Optional FastAPI Swagger Docs at `http://127.0.0.1:8000/docs`):**
  ```powershell
  .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
  ```
- **Terminal 3 (Optional Live Target Lab at `http://127.0.0.1:5001`):**
  ```powershell
  .\.venv\Scripts\python.exe -m app.target_lab.reset
  .\.venv\Scripts\python.exe -m app.target_lab.app
  ```

## Step 2: Live Walkthrough in Streamlit
1. Open **9. Settings / Safety** to show DB, Semgrep, Bandit, and LLM provider health checks.
2. Open **1. Home / New Scan** → **Local Target Lab** → click **Load Target Lab Snapshot**.
3. Select **ASSISTED_FIX**, keep `V01,V03` in the filter, confirm authorization, and click **Start Background Scan**.
4. Open **3. Live Scan / Battle Log** to watch `SCAN` → `RED_TEAM` → `BLUE_TEAM` → `VERIFY` events.
5. Open **4. Findings Dashboard** to show Language & Analyzer Coverage (`SUPPORTED` / `PARTIALLY_SUPPORTED`) and `VERIFIED` findings.
6. Open **5. Finding Detail** to show CWE, redacted code snippet, and Red-Team HTTP evidence.
7. Open **6. Patch Review** to inspect the minimal unified diff (and `.diff` download).
8. Open **7. Verification Result** to show `EXPLOIT_BLOCKED` and `13 passed, 0 failed` regression gates.
9. Open **8. Reports / History** to download the JSON or HTML report.
