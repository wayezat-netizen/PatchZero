# Target Lab Routes & Seeded Accounts

Base URL (local lab): `http://127.0.0.1:5001`

## Seeded Lab Accounts (Non-Production Test Data Only)

| Username | Password   | Role  | Notes |
|----------|------------|-------|-------|
| `admin`  | `admin123` | admin | Seeded admin account for normal admin tests |
| `alice`  | `alice123` | user  | Owns Note `1` |
| `bob`    | `bob123`   | user  | Owns Note `2` (IDOR sentinel) |

## Stable Portal Routes

| Method | Path | Purpose | Linked Benchmark Case |
|--------|------|---------|-----------------------|
| `GET` | `/` | Portal landing page | `V15` (headers) |
| `GET`, `POST` | `/register` | User registration | — |
| `GET`, `POST` | `/login` | User login | `V01` (SQLi), `V09` (cookie flags) |
| `GET`, `POST` | `/logout` | Session logout | — |
| `GET` | `/dashboard` | Authenticated user dashboard | `V15` |
| `GET` | `/search?q=...` | Catalog item search | `V03` (Reflected XSS) |
| `GET`, `POST` | `/comments` | Feedback comments list/post | `V04` (Stored XSS) |
| `GET` | `/download?file=...` | Download sample file | `V06` (Path Traversal) |
| `GET` | `/profile` | Authenticated profile page | — |
| `POST` | `/profile/update` | Update email & bio | `V07` (Missing CSRF) |
| `GET` | `/notes/<int:note_id>` | View user note | `V08` (IDOR) |
| `GET`, `POST` | `/upload` | Upload file to lab uploads | `V11` (Unsafe Upload) |
| `GET` | `/admin` | Admin HTML panel | `V02` (Broken Auth) |
| `GET` | `/admin/users` | Admin JSON user listing | `V02` (Broken Auth) |
| `GET` | `/item-lookup?id=...` | Lookup item JSON by ID | `V10` (Traceback Exposure) |
| `GET` | `/tools/checksum?filename=...` | File SHA-256 & diag echo | `V12` (Command Injection) |
| `GET` | `/go?next=...` | Navigation redirect helper | `V13` (Open Redirect) |
| `GET` | `/api/public-summary` | Public JSON summary | `V14` (Insecure CORS) |
| `POST` | `/api/token-verify` | HMAC token verification | `V05` (Hardcoded Secret) |
| `POST` | `/api/auth-audit` | Auth audit log endpoint | `V17` (Sensitive Log Data) |

## Test-Only Lab Hooks (`LAB_MODE=true` and non-production only)

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/_lab/health` | Lab readiness & DB path |
| `POST` | `/_lab/reset` | Restore deterministic SQLite & filesystem baseline |
| `GET` | `/_lab/seed-info` | Seeded usernames & roles (no passwords) |
