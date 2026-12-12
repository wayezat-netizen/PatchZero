# PatchZero API Contract (`/api/v1`)

All endpoints return JSON and use the standard error envelope:
`{"error": {"code": "...", "message": "...", "details": null, "request_id": "uuid"}}`

## Endpoints

| Method + Path | Purpose | Status Codes |
|---|---|---|
| `GET /api/v1/health` | Health check (App, DB, Semgrep, Bandit, LLM status; no secrets) | `200` |
| `GET /api/v1/projects` | List ingested projects | `200` |
| `POST /api/v1/projects` | Create project from JSON (`local_lab`, `github`, `website_url`) or multipart ZIP/files | `201`, `400`, `403`, `413`, `422` |
| `GET /api/v1/projects/{project_id}` | Get project profile and snapshot status | `200`, `404` |
| `POST /api/v1/scans` | Start a scan job (`REPORT_ONLY` or `ASSISTED_FIX`) | `202`, `400`, `404` |
| `GET /api/v1/scans` | List all scan jobs | `200` |
| `GET /api/v1/scans/{job_id}` | Get job state, progress, coverage, and analyzer runs | `200`, `404` |
| `POST /api/v1/scans/{job_id}/stop` | Cancel a running scan job | `200`, `404` |
| `GET /api/v1/scans/{job_id}/events` | Paginated Battle Log events (`offset`, `limit`) | `200`, `404` |
| `GET /api/v1/scans/{job_id}/findings` | Filterable findings list (`severity`, `status`, `language`, `cwe`) | `200`, `404` |
| `GET /api/v1/findings/{finding_id}` | Finding detail with redacted evidence | `200`, `404` |
| `POST /api/v1/findings/{finding_id}/explain` | Generate/refresh LLM triage explanation | `200`, `404` |
| `POST /api/v1/findings/{finding_id}/verify` | Run bounded Red-Team lab verification | `200`, `404` |
| `POST /api/v1/findings/{finding_id}/patch-proposals` | Generate Blue-Team unified diff proposal | `200`, `404` |
| `POST /api/v1/patches/{patch_id}/apply` | Apply validated diff to disposable workspace | `200`, `404`, `409` |
| `POST /api/v1/patches/{patch_id}/verify` | Run syntax, quality, security re-attack/SAST re-check, and regression gates | `200`, `404` |
| `POST /api/v1/patches/{patch_id}/rollback` | Restore prior disposable workspace snapshot | `200`, `404`, `409` |
| `POST /api/v1/patches/{patch_id}/reject` | Reject a proposed patch during review | `200`, `404` |
| `POST /api/v1/patches/{patch_id}/regenerate` | Regenerate a new Blue-Team patch proposal | `200`, `404` |
| `GET /api/v1/reports/{job_id}?format=json\|html` | Download JSON or HTML security report | `200`, `404` |
