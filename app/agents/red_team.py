"""Controlled Red-Team verifier restricted to allowlisted lab targets (Spec Sec 6.2, 8.3)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import io
import ipaddress
from typing import Any, Callable, Literal
from urllib.parse import urlparse

from pydantic import BaseModel
import requests

from app.core.findings.schema import Evidence, redact_secrets


RedTeamStatus = Literal["CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"]


class ScopeValidationError(ValueError):
    """Raised when a target URL or scope violates PatchZero authorization/safety policy."""


class RedTeamResult(BaseModel):
    """Structured result of bounded Red-Team lab verification."""

    finding_id: str
    case_id: str | None = None
    status: RedTeamStatus
    security_test_name: str | None = None
    attempts: int = 0
    summary: str
    evidence: Evidence | None = None


@dataclass(frozen=True)
class LabTestCase:
    case_id: str
    cwe_id: str
    security_test_name: str
    method: str
    path: str
    description: str
    execute: Callable[[Any], tuple[bool, str, str]]


def validate_target_scope(scope: dict[str, Any] | None) -> str:
    """Enforce strict allowlist: local lab only unless explicitly authorized."""
    cfg = scope or {}
    lab_mode = bool(cfg.get("lab_mode", False))
    target_url = str(cfg.get("target_url") or "http://127.0.0.1:5001").strip()
    if target_url == "testclient":
        if not lab_mode:
            raise ScopeValidationError("testclient target requires lab_mode=True.")
        return target_url

    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ScopeValidationError(f"Invalid target URL: {target_url}")

    host = parsed.hostname.lower()
    if lab_mode and host in {"127.0.0.1", "localhost"}:
        return target_url.rstrip("/")

    # Block private/link-local/metadata IPs for non-lab targets
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
        raise ScopeValidationError(f"Blocked private/reserved IP target: {host}")

    allowlisted = {str(h).lower() for h in (cfg.get("allowlisted_hosts") or [])}
    authorized = bool(cfg.get("authorized", False))
    if not (authorized and host in allowlisted):
        raise ScopeValidationError(
            f"Target host '{host}' is not in authorized scope allowlist."
        )
    return target_url.rstrip("/")


class _HttpSessionAdapter:
    """Unifies requests.Session (live URL) and FlaskClient (in-process test client)."""

    def __init__(self, target: Any) -> None:
        self._target = target
        self._is_flask_client = not isinstance(target, str)
        self._session = requests.Session() if isinstance(target, str) else None
        self._base_url = target.rstrip("/") if isinstance(target, str) else ""

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        content_type: str | None = None,
    ) -> tuple[int, dict[str, str], str]:
        if self._is_flask_client:
            kwargs: dict[str, Any] = {
                "method": method,
                "query_string": params,
                "headers": headers or {},
                "follow_redirects": False,
            }
            if json_body is not None:
                kwargs["json"] = json_body
            elif data is not None:
                kwargs["data"] = data
            if content_type:
                kwargs["content_type"] = content_type
            resp = self._target.open(path, **kwargs)
            return resp.status_code, dict(resp.headers), resp.get_data(as_text=True)

        assert self._session is not None
        req_kwargs: dict[str, Any] = {
            "params": params,
            "headers": headers,
            "allow_redirects": False,
            "timeout": 10,
        }
        if json_body is not None:
            req_kwargs["json"] = json_body
        elif isinstance(data, dict) and any(isinstance(v, tuple) for v in data.values()):
            files = {k: v for k, v in data.items() if isinstance(v, tuple)}
            form = {k: v for k, v in data.items() if not isinstance(v, tuple)}
            req_kwargs["files"] = files
            req_kwargs["data"] = form
        elif data is not None:
            req_kwargs["data"] = data

        resp = self._session.request(method, f"{self._base_url}{path}", **req_kwargs)
        return resp.status_code, dict(resp.headers), resp.text

    def login_alice(self) -> None:
        """Authenticate synthetic lab test user alice for authenticated lab probes."""
        self.request("POST", "/login", data={"username": "alice", "password": "alice123"})


def _probe_v01_sqli(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, headers, _ = http.request(
        "POST",
        "/login",
        data={"username": "admin' -- ", "password": "wrong-password"},
    )
    location = headers.get("Location", "")
    confirmed = status == 302 and "/dashboard" in location
    return (
        confirmed,
        "POST /login (username=admin' -- , password=[REDACTED])",
        f"HTTP {status}, Location={location or 'none'}",
    )


def _probe_v02_broken_auth(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, _, body = http.request("GET", "/admin/users")
    confirmed = status == 200 and '"admin"' in body
    return (
        confirmed,
        "GET /admin/users (unauthenticated)",
        f"HTTP {status}, admin_record_exposed={confirmed}",
    )


def _probe_v03_reflected_xss(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    payload = "<script>alert('v03')</script>"
    status, _, body = http.request("GET", "/search", params={"q": payload})
    confirmed = status == 200 and payload in body
    return (
        confirmed,
        "GET /search?q=<script>alert('v03')</script>",
        f"HTTP {status}, unescaped_reflection={confirmed}",
    )


def _probe_v04_stored_xss(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    http.login_alice()
    payload = "<svg onload=alert('v04')>"
    post_status, _, _ = http.request("POST", "/comments", data={"body": payload})
    get_status, _, body = http.request("GET", "/comments")
    confirmed = post_status == 302 and get_status == 200 and payload in body
    return (
        confirmed,
        "POST /comments + GET /comments (<svg onload=alert('v04')>)",
        f"POST={post_status}, GET={get_status}, unescaped_stored_xss={confirmed}",
    )


def _probe_v05_hardcoded_secret(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    known_secret = "pz_lab_hardcoded_secret_key_9f8a7b6c5d"
    subject = "alice"
    forged_sig = hmac.new(known_secret.encode("utf-8"), subject.encode("utf-8"), hashlib.sha256).hexdigest()
    status, _, body = http.request("POST", "/api/token-verify", json_body={"subject": subject, "signature": forged_sig})
    confirmed = status == 200 and '"valid":true' in body.replace(" ", "").lower()
    return (
        confirmed,
        "POST /api/token-verify (HMAC signed with hardcoded lab literal)",
        f"HTTP {status}, forged_token_accepted={confirmed}",
    )


def _probe_v06_path_traversal(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, _, body = http.request("GET", "/download", params={"file": "../secret_lab_note.txt"})
    confirmed = status == 200 and "PATCHZERO_LAB_TRAVERSAL_MARKER_ONLY" in body
    return (
        confirmed,
        "GET /download?file=../secret_lab_note.txt",
        f"HTTP {status}, sentinel_marker_read={confirmed}",
    )


def _probe_v07_missing_csrf(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    http.login_alice()
    status, headers, _ = http.request(
        "POST",
        "/profile/update",
        data={"email": "csrf-probe@patchzero.lab", "bio": "red-team csrf probe"},
    )
    confirmed = status == 302 and "/profile" in headers.get("Location", "")
    return (
        confirmed,
        "POST /profile/update (authenticated, no CSRF token)",
        f"HTTP {status}, state_changed_without_csrf={confirmed}",
    )


def _probe_v08_idor(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    http.login_alice()
    status, _, body = http.request("GET", "/notes/2")
    confirmed = status == 200 and "PRIVATE_BOB_NOTE_CONTENT_IDOR_LAB_SENTINEL" in body
    return (
        confirmed,
        "GET /notes/2 (authenticated as alice)",
        f"HTTP {status}, bob_private_note_exposed={confirmed}",
    )


def _probe_v09_weak_cookie(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, headers, _ = http.request("POST", "/login", data={"username": "alice", "password": "alice123"})
    set_cookie = headers.get("Set-Cookie", "")
    confirmed = status == 302 and "session=" in set_cookie and ("httponly" not in set_cookie.lower() or "samesite" not in set_cookie.lower())
    return (
        confirmed,
        "POST /login (inspect Set-Cookie flags)",
        f"HTTP {status}, weak_cookie_flags={confirmed}",
    )


def _probe_v10_verbose_error(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, _, body = http.request("GET", "/item-lookup", params={"id": "not_an_int"})
    confirmed = status == 500 and "Traceback (most recent call last)" in body
    return (
        confirmed,
        "GET /item-lookup?id=not_an_int",
        f"HTTP {status}, traceback_exposed={confirmed}",
    )


def _probe_v11_unsafe_upload(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    http.login_alice()
    status, _, body = http.request(
        "POST",
        "/upload",
        data={"file": (io.BytesIO(b"print('redteam-probe')\n"), "redteam_probe.py")},
        content_type="multipart/form-data",
    )
    confirmed = status == 201 and "redteam_probe.py" in body
    return (
        confirmed,
        "POST /upload (filename=redteam_probe.py)",
        f"HTTP {status}, executable_extension_accepted={confirmed}",
    )


def _probe_v12_command_injection(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, _, body = http.request("GET", "/tools/checksum", params={"filename": "welcome.txt && echo PATCHZERO_CMD_MARKER"})
    confirmed = status == 200 and "PATCHZERO_CMD_MARKER" in body
    return (
        confirmed,
        "GET /tools/checksum?filename=welcome.txt && echo PATCHZERO_CMD_MARKER",
        f"HTTP {status}, command_marker_executed={confirmed}",
    )


def _probe_v13_open_redirect(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, headers, _ = http.request("GET", "/go", params={"next": "https://example.org/phish"})
    location = headers.get("Location", "")
    confirmed = status in {301, 302, 303, 307, 308} and location.startswith("https://example.org")
    return (
        confirmed,
        "GET /go?next=https://example.org/phish",
        f"HTTP {status}, Location={location or 'none'}",
    )


def _probe_v14_insecure_cors(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, headers, _ = http.request(
        "GET",
        "/api/public-summary",
        headers={"Origin": "https://untrusted.example"},
    )
    acao = headers.get("Access-Control-Allow-Origin", "")
    confirmed = status == 200 and acao in {"*", "https://untrusted.example"}
    return (
        confirmed,
        "GET /api/public-summary (Origin: https://untrusted.example)",
        f"HTTP {status}, Access-Control-Allow-Origin={acao or 'none'}",
    )


def _probe_v15_missing_headers(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, headers, _ = http.request("GET", "/")
    lower_keys = {k.lower() for k in headers}
    missing = [
        h for h in ("x-content-type-options", "x-frame-options", "content-security-policy")
        if h not in lower_keys
    ]
    confirmed = status == 200 and len(missing) > 0
    return (
        confirmed,
        "GET /",
        f"HTTP {status}, missing_headers={missing}",
    )


def _probe_v17_sensitive_logging(http: _HttpSessionAdapter) -> tuple[bool, str, str]:
    status, _, body = http.request(
        "POST",
        "/api/auth-audit",
        json_body={"username": "alice", "password": "RedTeamProbeSecret!"},
    )
    confirmed = status == 201 and '"recorded":true' in body.replace(" ", "").lower()
    return (
        confirmed,
        "POST /api/auth-audit (username=alice, password=[REDACTED])",
        f"HTTP {status}, audit_endpoint_accepted_secret_probe={confirmed}",
    )


LAB_TEST_CATALOG: dict[str, LabTestCase] = {
    "V01": LabTestCase("V01", "CWE-89", "test_v01_sql_injection_login", "POST", "/login", "SQLi auth bypass", _probe_v01_sqli),
    "V02": LabTestCase("V02", "CWE-287", "test_v02_broken_auth_admin_route", "GET", "/admin/users", "Unauthenticated admin access", _probe_v02_broken_auth),
    "V03": LabTestCase("V03", "CWE-79", "test_v03_reflected_xss_search", "GET", "/search", "Reflected XSS in search", _probe_v03_reflected_xss),
    "V04": LabTestCase("V04", "CWE-79", "test_v04_stored_xss_comments", "POST", "/comments", "Stored XSS in comments", _probe_v04_stored_xss),
    "V05": LabTestCase("V05", "CWE-798", "test_v05_hardcoded_secret", "POST", "/api/token-verify", "Hardcoded HMAC signing secret", _probe_v05_hardcoded_secret),
    "V06": LabTestCase("V06", "CWE-22", "test_v06_path_traversal_download", "GET", "/download", "Path traversal on download", _probe_v06_path_traversal),
    "V07": LabTestCase("V07", "CWE-352", "test_v07_missing_csrf_profile_update", "POST", "/profile/update", "Missing CSRF on profile update", _probe_v07_missing_csrf),
    "V08": LabTestCase("V08", "CWE-639", "test_v08_idor_user_notes", "GET", "/notes/2", "IDOR on user notes", _probe_v08_idor),
    "V09": LabTestCase("V09", "CWE-614", "test_v09_weak_session_cookie_flags", "POST", "/login", "Weak session cookie flags", _probe_v09_weak_cookie),
    "V10": LabTestCase("V10", "CWE-209", "test_v10_verbose_error_traceback", "GET", "/item-lookup", "Verbose traceback exposure", _probe_v10_verbose_error),
    "V11": LabTestCase("V11", "CWE-434", "test_v11_unsafe_file_upload", "POST", "/upload", "Unrestricted file upload", _probe_v11_unsafe_upload),
    "V12": LabTestCase("V12", "CWE-78", "test_v12_command_injection_checksum", "GET", "/tools/checksum", "Command injection in checksum", _probe_v12_command_injection),
    "V13": LabTestCase("V13", "CWE-601", "test_v13_open_redirect", "GET", "/go", "Open redirect", _probe_v13_open_redirect),
    "V14": LabTestCase("V14", "CWE-942", "test_v14_insecure_cors_reflection", "GET", "/api/public-summary", "Permissive CORS", _probe_v14_insecure_cors),
    "V15": LabTestCase("V15", "CWE-693", "test_v15_missing_security_headers", "GET", "/", "Missing security headers", _probe_v15_missing_headers),
    "V17": LabTestCase("V17", "CWE-532", "test_v17_sensitive_data_in_logs", "POST", "/api/auth-audit", "Sensitive data in logs", _probe_v17_sensitive_logging),
}


def verify_finding_in_lab(
    finding: dict[str, Any],
    *,
    scope: dict[str, Any],
    flask_client: Any = None,
    max_attempts: int = 5,
) -> RedTeamResult:
    """Execute bounded, non-destructive Red-Team proof for a candidate finding."""
    finding_id = str(finding.get("finding_id") or "")
    case_id = finding.get("benchmark_case_id")

    # Web DAST findings already contain live HTTP observation evidence
    if finding.get("analyzer") == "web_dast":
        rule_id = str(finding.get("analyzer_rule_id") or "")
        is_active_proof = rule_id in {"web_dast.reflected-xss", "web_dast.open-redirect", "web_dast.insecure-cors"}
        return RedTeamResult(
            finding_id=finding_id,
            case_id=case_id,
            status="CONFIRMED" if is_active_proof else "NOT_CONFIRMED",
            attempts=1,
            summary=(
                "Confirmed via bounded HTTP response observation."
                if is_active_proof
                else "Passive HTTP observation only; active exploitation not attempted."
            ),
        )

    case_id = finding.get("benchmark_case_id")
    test_case = LAB_TEST_CATALOG.get(str(case_id or "").upper())
    cfg = scope or {}

    if test_case is None and not cfg.get("target_url") and not cfg.get("lab_mode"):
        return RedTeamResult(
            finding_id=finding_id,
            case_id=case_id,
            status="INCONCLUSIVE",
            attempts=0,
            summary=(
                f"Static-only or unmapped case '{case_id or 'unknown'}': "
                "runtime exploit proof unavailable without a matching lab/URL probe."
            ),
        )

    try:
        validated_target = validate_target_scope(scope)
    except ScopeValidationError as exc:
        return RedTeamResult(
            finding_id=finding_id,
            case_id=case_id,
            status="INCONCLUSIVE",
            attempts=0,
            summary=f"Scope validation blocked Red-Team test: {exc}",
        )

    if test_case is None:
        return RedTeamResult(
            finding_id=finding_id,
            case_id=case_id,
            status="INCONCLUSIVE",
            attempts=0,
            summary=(
                f"Static-only or unmapped case '{case_id or 'unknown'}': "
                "runtime exploit proof unavailable without a matching lab/URL probe."
            ),
        )

    adapter = _HttpSessionAdapter(flask_client if flask_client is not None else validated_target)
    attempts = 0
    last_req = ""
    last_resp = ""
    confirmed = False

    try:
        for _ in range(min(1, max_attempts)):
            attempts += 1
            confirmed, last_req, last_resp = test_case.execute(adapter)
            if confirmed:
                break
    except requests.RequestException as exc:
        return RedTeamResult(
            finding_id=finding_id,
            case_id=test_case.case_id,
            status="INCONCLUSIVE",
            security_test_name=test_case.security_test_name,
            attempts=attempts,
            summary=f"Target lab unreachable during Red-Team check: {type(exc).__name__}",
        )

    status: RedTeamStatus = "CONFIRMED" if confirmed else "NOT_CONFIRMED"
    evidence = Evidence(
        finding_id=finding_id,
        kind="red_team_http",
        redacted_request=redact_secrets(last_req),
        response_summary=redact_secrets(last_resp),
        analyzer="red_team",
        raw={"case_id": test_case.case_id, "scope": validated_target, "confirmed": confirmed},
    )
    return RedTeamResult(
        finding_id=finding_id,
        case_id=test_case.case_id,
        status=status,
        security_test_name=test_case.security_test_name,
        attempts=attempts,
        summary=f"Red-Team probe for {test_case.case_id} ({test_case.cwe_id}): {status} ({last_resp}).",
        evidence=evidence,
    )
