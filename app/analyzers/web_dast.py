"""Bounded, scope-enforced Website URL DAST scanner (Spec Sec 3.4, 5.1, 8.3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import ipaddress
import re
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from app.core.findings.schema import Evidence, Finding, FindingLocation, redact_secrets


_DESTRUCTIVE_HINTS = ("logout", "signout", "delete", "remove", "destroy", "reset", "drop", "pay", "checkout")
_REDIRECT_PARAM_NAMES = {"next", "redirect", "redirect_to", "return", "return_to", "url", "goto"}
_TRACEBACK_RE = re.compile(r"(Traceback \(most recent call last\)|Werkzeug Debugger|ZeroDivisionError|sqlite3\.OperationalError)")


class WebDastScopeError(ValueError):
    """Raised when a URL target or redirect violates DAST authorization/scope rules."""


@dataclass
class _DiscoveredForm:
    action: str
    method: str
    inputs: list[tuple[str, str]] = field(default_factory=list)


class _PageDiscoveryParser(HTMLParser):
    """Safely extract same-origin links and HTML forms without executing scripts."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[_DiscoveredForm] = []
        self._current_form: _DiscoveredForm | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
        elif t == "form":
            self._current_form = _DiscoveredForm(
                action=attr_map.get("action", ""),
                method=(attr_map.get("method") or "GET").upper(),
            )
        elif t == "input" and self._current_form is not None:
            name = attr_map.get("name", "")
            itype = (attr_map.get("type") or "text").lower()
            if name:
                self._current_form.inputs.append((name, itype))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def validate_dast_url(target_url: str, *, authorized: bool, lab_mode: bool = False) -> str:
    """Validate URL authorization and block private/metadata IP ranges (Spec Sec 3.4, 8.3)."""
    if not authorized and not lab_mode:
        raise WebDastScopeError("Explicit authorization confirmation is required for website URL assessment.")

    parsed = urlparse(target_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise WebDastScopeError(f"Invalid HTTP/HTTPS target URL: {target_url}")

    host = parsed.hostname.lower()
    if lab_mode and host in {"127.0.0.1", "localhost"}:
        return target_url.strip().rstrip("/")

    if host in {"localhost", "metadata.google.internal"}:
        raise WebDastScopeError(f"Blocked internal/metadata host: {host}")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
        raise WebDastScopeError(f"Blocked private/loopback/metadata IP target: {host}")

    return target_url.strip().rstrip("/")


class _HttpClient:
    """Thin HTTP adapter supporting requests.Session or FlaskClient for tests."""

    def __init__(self, base_url: str, *, flask_client: Any = None, timeout: int = 8) -> None:
        self.base_url = base_url.rstrip("/")
        self._flask = flask_client
        self._session = requests.Session() if flask_client is None else None
        self.timeout = timeout
        self.requests_made = 0

    def get(
        self,
        url_or_path: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str, list[str]]:
        self.requests_made += 1
        if self._flask is not None:
            parsed = urlparse(url_or_path)
            path = parsed.path or "/"
            resp = self._flask.get(
                path,
                query_string=params or parsed.query,
                headers=headers or {},
                follow_redirects=False,
            )
            hdrs = {k: v for k, v in resp.headers.items()}
            set_cookies = resp.headers.getlist("Set-Cookie") if hasattr(resp.headers, "getlist") else []
            return resp.status_code, hdrs, resp.get_data(as_text=True), set_cookies

        assert self._session is not None
        full = url_or_path if url_or_path.startswith("http") else urljoin(self.base_url + "/", url_or_path.lstrip("/"))
        resp = self._session.get(
            full,
            params=params,
            headers=headers,
            allow_redirects=False,
            timeout=self.timeout,
        )
        set_cookies: list[str] = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            set_cookies = list(resp.raw.headers.getlist("Set-Cookie"))
        elif "Set-Cookie" in resp.headers:
            set_cookies = [resp.headers["Set-Cookie"]]
        return resp.status_code, dict(resp.headers), resp.text, set_cookies


@dataclass
class WebDastReport:
    findings: list[Finding]
    discovered_urls: list[str]
    discovered_forms: int
    requests_made: int
    active_mode: bool
    duration_ms: int
    stopped_reason: str | None = None
    error_guidance: str | None = None


def format_dast_http_error(exc: requests.RequestException, target_url: str) -> tuple[str, str]:
    """Return a clear error summary and actionable fix guidance for common DAST HTTP/TLS failures."""
    parsed = urlparse(target_url)
    host = parsed.hostname or target_url
    scheme = (parsed.scheme or "http").lower()

    if isinstance(exc, requests.exceptions.SSLError):
        http_alt = f"http://{parsed.netloc}{parsed.path or '/'}" if parsed.netloc else "http://<host>"
        return (
            f"Target HTTP error: SSLError — TLS/SSL certificate verification failed for '{target_url}'.",
            f"This HTTPS site has an untrusted, expired, or mismatched SSL certificate (or does not support HTTPS). "
            f"Try scanning '{http_alt}' if the site serves HTTP, fix the server's TLS certificate, or test with the local lab at http://127.0.0.1:5001.",
        )
    if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout, requests.exceptions.Timeout)):
        return (
            f"Target HTTP error: {type(exc).__name__} — '{host}' did not respond within the request timeout.",
            "The target site may be offline, overloaded, or blocked by a firewall/ISP. "
            "Confirm the URL loads in your browser, or test locally with http://127.0.0.1:5001 (`python -m app.target_lab.app`).",
        )
    if isinstance(exc, requests.exceptions.ConnectionError):
        return (
            f"Target HTTP error: ConnectionError — could not establish a connection to '{host}'.",
            "Check the URL spelling and your network/DNS access. If scanning the local Target Lab (127.0.0.1:5001), ensure `python -m app.target_lab.app` is running.",
        )
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return (
            f"Target HTTP error: TooManyRedirects — '{target_url}' entered a redirect loop.",
            "Point Target URL directly to the final landing path (e.g. /login or /index) instead of a redirecting root URL.",
        )
    return (
        f"Target HTTP error: {type(exc).__name__} — request to '{target_url}' failed.",
        "Verify the URL is reachable and returns a normal HTTP response in your browser.",
    )


class WebDastScanner:
    """Performs passive discovery/checks and optional bounded active checks on an authorized URL."""

    def __init__(self, *, max_pages: int = 12, max_requests: int = 25, timeout_seconds: int = 8) -> None:
        self.max_pages = max_pages
        self.max_requests = max_requests
        self.timeout_seconds = timeout_seconds

    def scan(
        self,
        *,
        target_url: str,
        project_id: str,
        job_id: str,
        authorized: bool,
        lab_mode: bool = False,
        active_mode: bool = False,
        flask_client: Any = None,
    ) -> WebDastReport:
        started = time.monotonic()
        base_url = validate_dast_url(target_url, authorized=authorized, lab_mode=lab_mode)
        base_parsed = urlparse(base_url)
        client = _HttpClient(base_url, flask_client=flask_client, timeout=self.timeout_seconds)

        visited: list[str] = []
        seen: set[str] = set()
        queue: list[str] = [base_url + ("" if base_parsed.path else "/")]
        forms_found: list[tuple[str, _DiscoveredForm]] = []
        findings: list[Finding] = []
        seen_finding_keys: set[tuple[str, str]] = set()
        stopped_reason: str | None = None
        error_guidance: str | None = None

        def _add_finding(
            *,
            rule_id: str,
            title: str,
            description: str,
            severity: str,
            confidence: str,
            cwe: str,
            owasp: str,
            url: str,
            method: str,
            parameter: str | None,
            req_desc: str,
            resp_desc: str,
            remediation: str,
        ) -> None:
            key = (rule_id, url)
            if key in seen_finding_keys:
                return
            seen_finding_keys.add(key)
            findings.append(
                Finding(
                    project_id=project_id,
                    job_id=job_id,
                    title=title,
                    description=description,
                    severity=severity,  # type: ignore[arg-type]
                    confidence=confidence,  # type: ignore[arg-type]
                    status="CANDIDATE",
                    cwe_ids=[cwe],
                    owasp_category=owasp,
                    language="http",
                    framework=None,
                    location=FindingLocation(url=url, method=method, parameter=parameter),
                    evidence=[
                        Evidence(
                            kind="web_dast",
                            redacted_request=redact_secrets(req_desc),
                            response_summary=redact_secrets(resp_desc),
                            analyzer="web_dast",
                        )
                    ],
                    analyzer="web_dast",
                    analyzer_rule_id=rule_id,
                    remediation=remediation,
                    references=[f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html"],
                )
            )

        # 1. Passive crawl & observation (bounded by max_pages and max_requests)
        while queue and len(visited) < self.max_pages:
            if client.requests_made >= self.max_requests:
                stopped_reason = "Request budget reached."
                break
            cur_url = queue.pop(0)
            cur_parsed = urlparse(cur_url)
            if cur_parsed.netloc and cur_parsed.netloc.lower() != base_parsed.netloc.lower():
                continue
            if any(hint in cur_url.lower() for hint in _DESTRUCTIVE_HINTS):
                continue
            norm_key = f"{cur_parsed.path or '/'}?{cur_parsed.query}" if cur_parsed.query else (cur_parsed.path or "/")
            if norm_key in seen:
                continue
            seen.add(norm_key)

            try:
                status, headers, body, set_cookies = client.get(cur_url)
            except requests.RequestException as exc:
                stopped_reason, error_guidance = format_dast_http_error(exc, cur_url)
                break

            visited.append(cur_url)
            if status == 429:
                stopped_reason = "Rate limit (HTTP 429) received; stopping assessment."
                error_guidance = "The target server is rate-limiting automated requests. Wait a minute before re-scanning, or run in passive-only mode."
                break
            if status >= 500 and len(visited) == 1:
                stopped_reason = f"Target returned HTTP {status} (Server Error / Unavailable) on entry URL."
                error_guidance = "The target server is temporarily returning 5xx errors and could not serve pages to crawl. Retry later or scan a healthy/local target (http://127.0.0.1:5001)."

            lower_headers = {k.lower(): v for k, v in headers.items()}

            # Out-of-scope redirect check
            if status in {301, 302, 303, 307, 308}:
                loc = lower_headers.get("location", "")
                loc_parsed = urlparse(urljoin(cur_url, loc))
                if loc_parsed.netloc and loc_parsed.netloc.lower() != base_parsed.netloc.lower():
                    _add_finding(
                        rule_id="web_dast.external-redirect",
                        title="External Redirect Observed During Crawl",
                        description=f"Endpoint redirected outside target host to '{loc_parsed.netloc}'.",
                        severity="LOW",
                        confidence="MEDIUM",
                        cwe="CWE-601",
                        owasp="A01:2025-Broken Access Control",
                        url=cur_url,
                        method="GET",
                        parameter=None,
                        req_desc=f"GET {cur_url}",
                        resp_desc=f"HTTP {status} Location={loc}",
                        remediation="Restrict redirects to relative local paths or an explicit allowlist.",
                    )
                    continue

            # Check 1: Missing HTTP security headers (CWE-693) on first HTML/root response
            if len(visited) == 1:
                required = ["x-content-type-options", "x-frame-options", "content-security-policy", "referrer-policy"]
                if base_parsed.scheme == "https":
                    required.append("strict-transport-security")
                missing = [h for h in required if h not in lower_headers]
                if missing:
                    _add_finding(
                        rule_id="web_dast.missing-security-headers",
                        title="Missing Defensive HTTP Security Headers",
                        description=f"Response from {cur_url} omitted defensive headers: {', '.join(missing)}.",
                        severity="LOW",
                        confidence="HIGH",
                        cwe="CWE-693",
                        owasp="A02:2025-Security Misconfiguration",
                        url=cur_url,
                        method="GET",
                        parameter=None,
                        req_desc=f"GET {cur_url}",
                        resp_desc=f"HTTP {status}; missing={missing}",
                        remediation="Set X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Content-Security-Policy, and Referrer-Policy.",
                    )

            # Check 2: Weak cookie flags (CWE-614 / CWE-1004)
            for cookie_hdr in set_cookies:
                low_c = cookie_hdr.lower()
                weak = []
                if "httponly" not in low_c:
                    weak.append("HttpOnly")
                if "samesite" not in low_c:
                    weak.append("SameSite")
                if base_parsed.scheme == "https" and "secure" not in low_c:
                    weak.append("Secure")
                if weak:
                    _add_finding(
                        rule_id="web_dast.insecure-cookie-flags",
                        title="Session Cookie Missing Defensive Flags",
                        description=f"Set-Cookie header omitted {', '.join(weak)}.",
                        severity="MEDIUM",
                        confidence="HIGH",
                        cwe="CWE-614",
                        owasp="A02:2025-Security Misconfiguration",
                        url=cur_url,
                        method="GET",
                        parameter="Set-Cookie",
                        req_desc=f"GET {cur_url}",
                        resp_desc=f"HTTP {status}; missing cookie flags={weak}",
                        remediation="Configure cookies with HttpOnly=True, SameSite='Lax', and Secure=True over HTTPS.",
                    )

            # Check 3: Verbose traceback / technology disclosure (CWE-209)
            if _TRACEBACK_RE.search(body):
                _add_finding(
                    rule_id="web_dast.verbose-error-exposure",
                    title="Verbose Stack Trace / Debug Output Exposed",
                    description="HTTP response body contains raw server exception or debugger output.",
                    severity="MEDIUM",
                    confidence="HIGH",
                    cwe="CWE-209",
                    owasp="A02:2025-Security Misconfiguration",
                    url=cur_url,
                    method="GET",
                    parameter=None,
                    req_desc=f"GET {cur_url}",
                    resp_desc=f"HTTP {status}; traceback pattern matched in body",
                    remediation="Disable interactive debuggers and return generic error payloads while logging server-side.",
                )

            # Parse HTML links and forms
            ctype = lower_headers.get("content-type", "")
            if "html" in ctype or "<form" in body.lower() or "<a " in body.lower():
                parser = _PageDiscoveryParser()
                parser.feed(body)
                for link in parser.links:
                    joined = urljoin(cur_url, link)
                    lp = urlparse(joined)
                    if lp.netloc.lower() == base_parsed.netloc.lower() and lp.scheme in {"http", "https"}:
                        queue.append(joined.split("#", 1)[0])
                for form in parser.forms:
                    forms_found.append((cur_url, form))
                    if form.method == "POST":
                        has_csrf = any("csrf" in name.lower() or "token" in name.lower() for name, _ in form.inputs)
                        if not has_csrf:
                            action_url = urljoin(cur_url, form.action) if form.action else cur_url
                            _add_finding(
                                rule_id="web_dast.form-missing-csrf",
                                title="HTML POST Form Without Visible CSRF Token Field",
                                description=f"POST form targeting '{action_url}' has no visible CSRF hidden token field.",
                                severity="MEDIUM",
                                confidence="LOW",
                                cwe="CWE-352",
                                owasp="A01:2025-Broken Access Control",
                                url=action_url,
                                method="POST",
                                parameter=None,
                                req_desc=f"GET {cur_url} (passive form inspection)",
                                resp_desc=f"POST form inputs={[n for n, _ in form.inputs]} lack CSRF token",
                                remediation="Include and validate a per-session anti-CSRF token on state-changing POST forms.",
                            )

        # Check 4: Passive CORS header check (safe Origin header probe)
        if client.requests_made < self.max_requests and stopped_reason is None:
            for probe_path in [base_url + "/", urljoin(base_url + "/", "api/public-summary")]:
                if client.requests_made >= self.max_requests:
                    break
                try:
                    st, hdrs, _, _ = client.get(probe_path, headers={"Origin": "https://untrusted.example"})
                except requests.RequestException:
                    break
                low_h = {k.lower(): v for k, v in hdrs.items()}
                acao = low_h.get("access-control-allow-origin", "")
                acac = low_h.get("access-control-allow-credentials", "").lower()
                if st == 200 and (acao == "https://untrusted.example" or (acao == "*" and acac == "true")):
                    _add_finding(
                        rule_id="web_dast.insecure-cors",
                        title="Permissive CORS Origin Reflection / Wildcard Policy",
                        description=f"Endpoint reflected untrusted Origin header (ACAO='{acao}', ACAC='{acac or 'unset'}').",
                        severity="MEDIUM",
                        confidence="HIGH",
                        cwe="CWE-942",
                        owasp="A02:2025-Security Misconfiguration",
                        url=probe_path,
                        method="GET",
                        parameter="Origin",
                        req_desc=f"GET {probe_path} (Origin: https://untrusted.example)",
                        resp_desc=f"HTTP {st}; Access-Control-Allow-Origin={acao}, Credentials={acac or 'false'}",
                        remediation="Validate Origin against an explicit allowlist of trusted origins.",
                    )

        # 2. Bounded Active Checks (ONLY when explicitly enabled)
        if active_mode and stopped_reason is None:
            # 2a. Reflected XSS on discovered GET forms (safe non-destructive canary)
            canary = "<pzcheck>'\"<script>/*pz*/</script>"
            for page_url, form in forms_found:
                if form.method != "GET" or client.requests_made >= self.max_requests:
                    continue
                action_url = urljoin(page_url, form.action) if form.action else page_url
                text_inputs = [n for n, t in form.inputs if t in {"text", "search", "email", "url", ""}]
                if not text_inputs:
                    continue
                param_name = text_inputs[0]
                try:
                    st, _, body, _ = client.get(action_url, params={param_name: canary})
                except requests.RequestException:
                    continue
                if st == 200 and canary in body:
                    _add_finding(
                        rule_id="web_dast.reflected-xss",
                        title="Reflected Cross-Site Scripting (XSS) in GET Parameter",
                        description=f"Parameter '{param_name}' on {action_url} reflected unescaped HTML/script characters.",
                        severity="HIGH",
                        confidence="HIGH",
                        cwe="CWE-79",
                        owasp="A05:2025-Injection",
                        url=action_url,
                        method="GET",
                        parameter=param_name,
                        req_desc=f"GET {action_url}?{param_name}=<pzcheck>...",
                        resp_desc=f"HTTP {st}; unescaped canary reflected in HTML response",
                        remediation="HTML-encode dynamic user input in templates and remove unsafe raw filters.",
                    )

            # 2b. Open redirect check on discovered redirect-like query parameters
            for discovered in list(visited):
                if client.requests_made >= self.max_requests:
                    break
                dp = urlparse(discovered)
                for p_name in _REDIRECT_PARAM_NAMES:
                    if f"{p_name}=" in dp.query.lower():
                        probe_url = f"{dp.scheme}://{dp.netloc}{dp.path}" if dp.netloc else dp.path
                        try:
                            st, hdrs, _, _ = client.get(probe_url, params={p_name: "https://example.org/pz"})
                        except requests.RequestException:
                            continue
                        loc = {k.lower(): v for k, v in hdrs.items()}.get("location", "")
                        if st in {301, 302, 303, 307, 308} and loc.startswith("https://example.org"):
                            _add_finding(
                                rule_id="web_dast.open-redirect",
                                title="Open Redirect via Unvalidated Query Parameter",
                                description=f"Parameter '{p_name}' caused an external redirect to '{loc}'.",
                                severity="MEDIUM",
                                confidence="HIGH",
                                cwe="CWE-601",
                                owasp="A01:2025-Broken Access Control",
                                url=probe_url,
                                method="GET",
                                parameter=p_name,
                                req_desc=f"GET {probe_url}?{p_name}=https://example.org/pz",
                                resp_desc=f"HTTP {st}; Location={loc}",
                                remediation="Allow only local relative redirect paths or an explicit domain allowlist.",
                            )

        duration_ms = round((time.monotonic() - started) * 1000)
        return WebDastReport(
            findings=findings,
            discovered_urls=visited,
            discovered_forms=len(forms_found),
            requests_made=client.requests_made,
            active_mode=active_mode,
            duration_ms=duration_ms,
            stopped_reason=stopped_reason,
            error_guidance=error_guidance,
        )
