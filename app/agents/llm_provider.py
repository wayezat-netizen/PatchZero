"""Replaceable LLM provider adapter with structured output validation (Spec Sec 5.2, 14.3)."""

from __future__ import annotations

import difflib
import json
import os
from pathlib import Path
import re
from typing import Literal, Protocol

from urllib.parse import urlparse

from pydantic import BaseModel, Field, ValidationError
import requests

from app.agents.prompts import (
    BLUE_TEAM_PROMPT_VERSION,
    TRIAGE_PROMPT_VERSION,
    build_advisory_blue_team_messages,
    build_blue_team_messages,
    build_triage_messages,
)
from app.core.findings.schema import redact_secrets


class TriageOutput(BaseModel):
    explanation: str
    impact: str
    remediation: str
    priority_note: str = ""
    provider: str = "mock"
    model: str = "mock-deterministic-v1"
    prompt_version: str = TRIAGE_PROMPT_VERSION


class BlueTeamOutput(BaseModel):
    unified_diff: str = ""
    rationale: str = ""
    expected_security_property: str = ""
    assumptions: list[str] = Field(default_factory=list)
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    needs_human: bool = False
    provider: str = "mock"
    model: str = "mock-deterministic-v1"
    prompt_version: str = BLUE_TEAM_PROMPT_VERSION


class LLMProviderError(RuntimeError):
    """Raised when an LLM provider fails or returns invalid structured output."""


class LLMProvider(Protocol):
    provider_name: str
    model_name: str

    def explain_finding(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        severity: str,
        path: str | None,
        start_line: int | None,
        excerpt: str,
    ) -> TriageOutput: ...

    def propose_patch(
        self,
        *,
        case_id: str | None,
        title: str,
        cwe_ids: list[str],
        allowed_file: str,
        file_content: str,
        evidence_summary: str,
        previous_failure: str | None = None,
    ) -> BlueTeamOutput: ...

    def propose_advisory_patch(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        target_url: str,
        method: str,
        parameter: str | None,
        rule_id: str | None,
        evidence_summary: str,
        remediation_hint: str = "",
        previous_failure: str | None = None,
    ) -> BlueTeamOutput: ...


_CWE_GUIDANCE: dict[str, tuple[str, str]] = {
    "CWE-89": (
        "Untrusted input is interpolated into a SQL query string, allowing attackers to alter query logic.",
        "Use parameterized SQL placeholders (?, %s) and pass user values as bind parameters.",
    ),
    "CWE-79": (
        "User-controlled input is rendered in HTML without output escaping, enabling script injection.",
        "Remove '| safe' / raw HTML sinks and rely on framework auto-escaping or DOM textContent.",
    ),
    "CWE-287": (
        "A privileged route or action lacks authentication and role-based authorization checks.",
        "Enforce authenticated session validation and server-side role checks before serving data.",
    ),
    "CWE-22": (
        "A user-controlled filename or path is joined onto a directory without canonical containment.",
        "Resolve paths with Path.resolve() and assert target.is_relative_to(base_dir).",
    ),
    "CWE-78": (
        "Untrusted input reaches a shell-enabled subprocess invocation, permitting command chaining.",
        "Disable shell=True, pass fixed argument lists, and validate filenames strictly.",
    ),
    "CWE-489": (
        "Debug mode is enabled in application startup, risking interactive debugger exposure.",
        "Set debug=False in production/default entrypoints and control debug via safe local flags.",
    ),
    "CWE-601": (
        "Redirect targets are taken from request parameters without validating host/path safety.",
        "Validate URLs with urlparse() and allow only relative local paths or allowlisted hosts.",
    ),
    "CWE-614": (
        "Session cookies omit HttpOnly/SameSite/Secure flags, increasing session hijacking/CSRF risk.",
        "Set SESSION_COOKIE_HTTPONLY=True and SESSION_COOKIE_SAMESITE='Lax' (Secure=True on HTTPS).",
    ),
    "CWE-693": (
        "Responses omit standard defensive HTTP headers (CSP, X-Frame-Options, X-Content-Type-Options).",
        "Attach defensive headers in an after_request hook or reverse proxy.",
    ),
    "CWE-798": (
        "A secret or signing key literal is hardcoded in source code.",
        "Load credentials from environment variables or a secret manager without static defaults.",
    ),
    "CWE-942": (
        "CORS configuration reflects arbitrary Origin headers or permits wildcard origins with credentials.",
        "Validate Origin against an explicit trusted origin allowlist.",
    ),
}


def _make_unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    if old_text == new_text:
        return ""
    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    if old_lines and not old_lines[-1].endswith("\n"):
        old_lines[-1] += "\n"
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    diff_lines = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        n=3,
    )
    return "".join(diff_lines)


def _try_general_deterministic_patch(
    *,
    rel_path: str,
    cwe_ids: list[str],
    title: str,
    file_content: str,
) -> tuple[str, str, str] | None:
    """Apply safe, deterministic AST/pattern fixes for common CWEs in any project."""
    cwe_set = {c.upper() for c in cwe_ids}
    low_title = title.lower()

    # 1. Jinja2 | safe XSS (CWE-79)
    if ("CWE-79" in cwe_set or "safe" in low_title) and re.search(r"\{\{[^}]*\|\s*safe\b[^}]*\}\}", file_content):
        updated = re.sub(r"(\{\{[^}]*?)\s*\|\s*safe\b([^}]*\}\})", r"\1\2", file_content)
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Remove Jinja2 '| safe' filter so HTML auto-escaping encodes untrusted characters.",
                "HTML/script metacharacters in template variables are escaped on render.",
            )

    # 2. Flask debug=True (CWE-489)
    if ("CWE-489" in cwe_set or "debug" in low_title) and re.search(r"app\.run\([^)]*debug\s*=\s*True", file_content):
        updated = re.sub(r"(app\.run\([^)]*?)debug\s*=\s*True", r"\1debug=False", file_content)
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Disable Flask interactive debugger (debug=False) in application runner.",
                "Werkzeug interactive debugger is disabled.",
            )

    # 3. Weak session cookie flags (CWE-614 / CWE-1004)
    if ("CWE-614" in cwe_set or "CWE-1004" in cwe_set or "cookie" in low_title) and "SESSION_COOKIE_" in file_content:
        updated = file_content.replace('SESSION_COOKIE_HTTPONLY"] = False', 'SESSION_COOKIE_HTTPONLY"] = True')
        updated = updated.replace('SESSION_COOKIE_SAMESITE"] = None', 'SESSION_COOKIE_SAMESITE"] = "Lax"')
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Enforce HttpOnly=True and SameSite='Lax' on Flask session cookies.",
                "Session cookie includes HttpOnly and SameSite=Lax attributes.",
            )

    # 4. SQLi f-string on single-line execute(f"SELECT ... WHERE col = '{var}'") or query variable (CWE-89)
    if "CWE-89" in cwe_set or "sql" in low_title:
        fstr_pattern = re.compile(
            r"""([\w.()]+)\.execute\(\s*f(["'])(SELECT\s+[^"'\n]+\s+WHERE\s+\w+\s*=\s*)['"]\{(\w+)\}['"]\2\s*\)""",
            re.IGNORECASE,
        )
        match = fstr_pattern.search(file_content)
        if match:
            conn_expr, q1, sql_head, param_var = match.groups()
            replacement = f'{conn_expr}.execute({q1}{sql_head}?{q1}, ({param_var},))'
            updated = file_content[: match.start()] + replacement + file_content[match.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    f"Parameterize SQL query in {conn_expr}.execute() using '?' bind placeholder.",
                    "SQL metacharacters in user input cannot modify query structure.",
                )
        # 4b. Multi-line or single-line variable SQL query built with f-string placeholders passed to .execute(var)
        var_query_re = re.compile(
            r"""^([ \t]*)(\w+)\s*=\s*(?:\(\s*\n?((?:[ \t]*f?["'][^\n]*["']\s*\n?)+)[ \t]*\)|((?:f?["'][^\n"']*["'][ \t]*)+))\s*\n(?:[ \t]*#[^\n]*\n)*([ \t]*(?:(?:return\s+)?[A-Za-z_][\w.,\s]*=\s*|return\s+)?)([\w.()]+)\.execute\(\s*\2\s*\)""",
            re.MULTILINE,
        )
        qmatch = var_query_re.search(file_content)
        if qmatch:
            q_indent, q_var, q_multiline, q_singleline, e_prefix, conn_expr = qmatch.groups()
            q_lines_raw = q_multiline if q_multiline is not None else q_singleline
            params: list[str] = []
            def _sub_placeholder(m: re.Match[str]) -> str:
                params.append(m.group(1).strip())
                return "?"
            cleaned_lines = re.sub(r"""(['"])\{([A-Za-z_]\w*)\}\1""", _sub_placeholder, q_lines_raw)
            if params:
                cleaned_lines = re.sub(r"""(?<=\s)f(?=["'])""", "", cleaned_lines)
                cleaned_lines = re.sub(r"""^([ \t]*)f(?=["'])""", r"\1", cleaned_lines, flags=re.MULTILINE)
                param_tuple = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
                if q_multiline is not None:
                    q_assign = f"{q_indent}{q_var} = (\n{cleaned_lines.rstrip()}\n{q_indent})"
                else:
                    q_assign = f"{q_indent}{q_var} = {cleaned_lines.strip()}"
                replacement = (
                    f"{q_assign}\n"
                    f"{e_prefix}{conn_expr}.execute({q_var}, {param_tuple})"
                )
                updated = file_content[: qmatch.start()] + replacement + file_content[qmatch.end() :]
                diff = _make_unified_diff(rel_path, file_content, updated)
                if diff:
                    return (
                        diff,
                        f"Parameterize SQL query variable '{q_var}' with '?' bind placeholders in {conn_expr}.execute().",
                        "SQL metacharacters in user input cannot alter query logic.",
                    )

    # 5. Missing security headers hook (CWE-693)
    if ("CWE-693" in cwe_set or "security headers" in low_title) and "def _after_request" in file_content and 'response.headers["X-Content-Type-Options"]' not in file_content and 'response.headers.setdefault("X-Content-Type-Options"' not in file_content:
        updated = file_content.replace(
            "        return response",
            '        response.headers.setdefault("X-Content-Type-Options", "nosniff")\n'
            '        response.headers.setdefault("X-Frame-Options", "DENY")\n'
            '        response.headers.setdefault("Content-Security-Policy", "default-src \'self\'")\n'
            '        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")\n'
            "        return response",
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Set defensive X-Content-Type-Options, X-Frame-Options, CSP, and Referrer-Policy headers.",
                "HTTP responses include standard defensive security headers.",
            )

    # 6. Verbose traceback in error_routes (CWE-209)
    if ("CWE-209" in cwe_set or "traceback" in low_title) and '"traceback": traceback.format_exc()' in file_content:
        updated = re.sub(
            r'jsonify\(\s*\{\s*"error":\s*str\(exc\),\s*"exception_type":\s*type\(exc\)\.__name__,\s*"traceback":\s*traceback\.format_exc\(\),?\s*\}\s*\)',
            'jsonify({"error": "Invalid request or internal lookup failure."})',
            file_content,
            flags=re.DOTALL,
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Replace raw exception and traceback response with a generic error JSON payload.",
                "Stack traces and internal error details are no longer exposed to clients.",
            )

    # 7. Open redirect using urlparse validation (CWE-601)
    if ("CWE-601" in cwe_set or "redirect" in low_title) and "return redirect(next_url)" in file_content and "urlparse" not in file_content:
        updated = file_content.replace(
            "from flask import Blueprint, redirect, request",
            "from urllib.parse import urlparse\n\nfrom flask import Blueprint, redirect, request",
        ).replace(
            "    return redirect(next_url)",
            '    parsed = urlparse(next_url)\n'
            '    if parsed.scheme or parsed.netloc or not next_url.startswith("/"):\n'
            '        return redirect("/dashboard")\n'
            "    return redirect(next_url)",
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Validate redirect destination with urlparse() to permit local relative paths only.",
                "External redirect targets are blocked and fall back to /dashboard.",
            )

    # 8. Insecure CORS origin reflection (CWE-942)
    if ("CWE-942" in cwe_set or "cors" in low_title) and 'response.headers["Access-Control-Allow-Origin"] = origin' in file_content:
        updated = file_content.replace(
            '    if origin:\n'
            '        # VULNERABLE (V14 / CWE-942): reflects arbitrary Origin with credentials enabled\n'
            '        response.headers["Access-Control-Allow-Origin"] = origin\n'
            '        response.headers["Access-Control-Allow-Credentials"] = "true"\n'
            '    else:\n'
            '        response.headers["Access-Control-Allow-Origin"] = "*"',
            '    allowed_origins = {"http://127.0.0.1:5001", "http://localhost:5001"}\n'
            '    if origin in allowed_origins:\n'
            '        response.headers["Access-Control-Allow-Origin"] = origin\n'
            '        response.headers["Vary"] = "Origin"',
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Restrict CORS origin reflection to an explicit trusted origin allowlist without wildcard credentials.",
                "Untrusted Origin headers are not reflected in Access-Control-Allow-Origin.",
            )

    # 9. Sensitive plaintext password in log entry (CWE-532)
    if ("CWE-532" in cwe_set or "log" in low_title) and "password={secret_value}" in file_content:
        updated = file_content.replace(
            'entry = f"AUTH_AUDIT username={username} password={secret_value}"',
            'entry = f"AUTH_AUDIT username={username} password=[REDACTED]"',
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Redact secret/password field before writing authentication audit logs.",
                "Plaintext passwords are never written to log streams or files.",
            )

    # 10. Command injection echo in tools_routes (CWE-78)
    if ("CWE-78" in cwe_set or "shell" in low_title) and 'f"echo CHECKING:{filename}"' in file_content:
        updated = file_content.replace(
            '    proc = subprocess.run(\n'
            '        f"echo CHECKING:{filename}",\n'
            '        shell=True,\n'
            '        capture_output=True,\n'
            '        text=True,\n'
            '        timeout=3,\n'
            '        check=False,\n'
            '    )',
            '    safe_name = Path(filename).name\n'
            '    proc = subprocess.run(\n'
            '        ["python", "-c", "import sys; print(\'CHECKING:\' + sys.argv[1])", safe_name],\n'
            '        shell=False,\n'
            '        capture_output=True,\n'
            '        text=True,\n'
            '        timeout=3,\n'
            '        check=False,\n'
            '    )',
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Eliminate shell=True and pass sanitized filename as an explicit argv argument.",
                "Shell metacharacters in filename cannot execute additional OS commands.",
            )

    # 10b. General Python subprocess shell=True with "<cmd> " + var or f"<cmd> {var}" (CWE-78)
    if rel_path.lower().endswith(".py") and ("CWE-78" in cwe_set or "shell" in low_title or "command" in low_title):
        sub_concat_re = re.compile(
            r"""(subprocess\.(?:check_output|run|Popen)\(\s*)(?:(["'])([A-Za-z0-9_.-]+)\s+\2\s*\+\s*([^,\n]+)|f(["'])([A-Za-z0-9_.-]+)\s+\{([^}\n]+)\}\5)(,\s*[^)\n]*?)shell\s*=\s*True([^)\n]*\))"""
        )
        m = sub_concat_re.search(file_content)
        if m:
            prefix, _q1, cmd1, arg1, _q2, cmd2, arg2, mid, tail = m.groups()
            cmd_name = (cmd1 or cmd2 or "").strip()
            arg_expr = (arg1 or arg2 or "").strip()
            if cmd_name == "echo":
                argv_expr = f'[__import__("sys").executable, "-c", "import sys; print(sys.argv[1])", {arg_expr}]'
            else:
                argv_expr = f'[{json.dumps(cmd_name)}, {arg_expr}]'
            replacement = f"{prefix}{argv_expr}{mid}shell=False{tail}"
            updated = file_content[: m.start()] + replacement + file_content[m.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Disable shell=True and pass user input as an explicit argv element instead of a shell command string.",
                    "Shell metacharacters in user input cannot execute additional OS commands.",
                )
        # 10b-lit. Static literal command string with shell=True -> argv list with shell=False
        sub_lit_re = re.compile(
            r"""(subprocess\.(?:check_output|run|Popen)\(\s*)(["'])([^"'\n;&|`$<>]+)\2(,\s*[^)\n]*?)shell\s*=\s*True([^)\n]*\))"""
        )
        m_lit = sub_lit_re.search(file_content)
        if m_lit:
            import shlex
            prefix, _q, cmd_str, mid, tail = m_lit.groups()
            try:
                argv_parts = shlex.split(cmd_str)
            except ValueError:
                argv_parts = []
            if argv_parts:
                argv_expr = json.dumps(argv_parts)
                replacement = f"{prefix}{argv_expr}{mid}shell=False{tail}"
                updated = file_content[: m_lit.start()] + replacement + file_content[m_lit.end() :]
                diff = _make_unified_diff(rel_path, file_content, updated)
                if diff:
                    return (
                        diff,
                        "Replace shell=True command string with an explicit argument list and shell=False.",
                        "Subprocess executes directly without invoking an intermediate shell.",
                    )

    # 10c. General Python path traversal with open(os.path.join(BASE, expr)) (CWE-22)
    if rel_path.lower().endswith(".py") and ("CWE-22" in cwe_set or "path" in low_title or "traversal" in low_title):
        open_join_re = re.compile(
            r"""^([ \t]*)with\s+open\(\s*os\.path\.join\(\s*([^,\n]+?)\s*,\s*([^\n]+?)\s*\)\s*\)\s+as\s+(\w+)\s*:$""",
            re.MULTILINE,
        )
        m = open_join_re.search(file_content)
        if m:
            indent, base_expr, name_expr, handle_var = m.groups()
            replacement = (
                f"{indent}_base = os.path.realpath({base_expr})\n"
                f"{indent}_target = os.path.realpath(os.path.join(_base, {name_expr}))\n"
                f"{indent}if os.path.commonpath([_base, _target]) != _base or not os.path.isfile(_target):\n"
                f'{indent}    return ("Forbidden", 403)\n'
                f"{indent}with open(_target) as {handle_var}:"
            )
            updated = file_content[: m.start()] + replacement + file_content[m.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Resolve the requested path and enforce base-directory containment with os.path.commonpath() before opening.",
                    "Directory traversal paths outside the allowed folder are rejected with 403.",
                )
        # Also handle two-step `target_var = os.path.join(base_expr, name_expr)` before open()
        assign_join_re = re.compile(
            r"""^([ \t]*)(\w+)\s*=\s*os\.path\.join\(\s*([^,\n]+?)\s*,\s*([^\n]+?)\s*\)\s*$""",
            re.MULTILINE,
        )
        m2 = assign_join_re.search(file_content)
        if m2 and "commonpath(" not in file_content and "is_relative_to(" not in file_content:
            indent, target_var, base_expr, name_expr = m2.groups()
            reject_stmt = "abort(403, description=\"Invalid path.\")" if "abort(" in file_content else "return (\"Forbidden\", 403)"
            replacement = (
                f"{indent}_base = os.path.realpath({base_expr})\n"
                f"{indent}{target_var} = os.path.realpath(os.path.join(_base, {name_expr}))\n"
                f"{indent}if os.path.commonpath([_base, {target_var}]) != _base:\n"
                f"{indent}    {reject_stmt}"
            )
            updated = file_content[: m2.start()] + replacement + file_content[m2.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    f"Canonicalize {target_var} with os.path.realpath() and enforce base-directory containment with os.path.commonpath().",
                    "Directory traversal paths outside the base directory are rejected with 403.",
                )

    # 10d. General Python reflected HTML XSS concatenation: return "<tag>" + expr + "</tag>" (CWE-79)
    if rel_path.lower().endswith(".py") and ("CWE-79" in cwe_set or "xss" in low_title or "html" in low_title):
        html_concat_re = re.compile(
            r"""^([ \t]*)return\s+(["'][^"'\n]*<[a-zA-Z][^"'\n]*>[^"'\n]*["'])\s*\+\s*([^\n+]+?)\s*\+\s*(["'][^"'\n]*</[a-zA-Z][^"'\n]*>[^"'\n]*["'])\s*$""",
            re.MULTILINE,
        )
        m = html_concat_re.search(file_content)
        if m and "escape(" not in m.group(3):
            indent, open_tag, expr, close_tag = m.groups()
            replacement = (
                f"{indent}import html\n"
                f"{indent}return {open_tag} + html.escape(str({expr.strip()})) + {close_tag}"
            )
            updated = file_content[: m.start()] + replacement + file_content[m.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "HTML-escape untrusted user input with html.escape() before interpolating it into an HTML response.",
                    "Injected HTML tags and scripts are encoded as literal text.",
                )

    # 11. IDOR in note_routes (CWE-639)
    if ("CWE-639" in cwe_set or "idor" in low_title) and "WHERE id = ?" in file_content and "owner_id = ?" not in file_content:
        updated = file_content.replace(
            '"SELECT id, owner_id, title, content FROM notes WHERE id = ?",\n            (note_id,),',
            '"SELECT id, owner_id, title, content FROM notes WHERE id = ? AND owner_id = ?",\n            (note_id, user_id),',
        )
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Scope SQLite note lookup by owner_id = user_id to prevent cross-user IDOR.",
                "Users can only access notes belonging to their authenticated session user_id.",
            )

    # 12. JS/TS DOM XSS via .innerHTML (CWE-79)
    if rel_path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) and ("CWE-79" in cwe_set or "innerhtml" in low_title or "xss" in low_title):
        if ".innerHTML =" in file_content or ".innerHTML=" in file_content:
            updated = re.sub(r"\.innerHTML\s*=", ".textContent =", file_content)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Replace unsafe '.innerHTML' assignment with '.textContent' to prevent DOM XSS.",
                    "Untrusted strings are rendered as plain text instead of parsed as HTML.",
                )

    # 12b. JS/TS unsafe eval() -> JSON.parse() (CWE-95)
    if rel_path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) and ("CWE-95" in cwe_set or "eval" in low_title or "code execution" in low_title):
        js_eval_re = re.compile(r"(?<![.\w])eval\s*\(([^)\n]+)\)")
        if js_eval_re.search(file_content):
            updated = js_eval_re.sub(r"JSON.parse(\1)", file_content, count=1)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Replace unsafe eval() with JSON.parse() so untrusted input is parsed as data rather than executed as code.",
                    "Arbitrary JavaScript code execution via eval() is blocked.",
                )

    # 13. Python weak hash md5/sha1 -> sha256 (CWE-327 / CWE-916)
    if rel_path.lower().endswith(".py") and ("CWE-327" in cwe_set or "CWE-916" in cwe_set or "hash" in low_title or "md5" in low_title or "sha-1" in low_title):
        if re.search(r"\bhashlib\.(md5|sha1)\s*\(", file_content):
            updated = re.sub(r"\bhashlib\.(md5|sha1)\s*\(", "hashlib.sha256(", file_content)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Upgrade deprecated hashlib.md5/sha1 call to hashlib.sha256.",
                    "Weak MD5/SHA-1 digest algorithm is replaced with SHA-256.",
                )

    # 14. Python unsafe yaml.load -> yaml.safe_load (CWE-502)
    if rel_path.lower().endswith(".py") and ("CWE-502" in cwe_set or "yaml" in low_title or "deserializ" in low_title):
        if re.search(r"\byaml\.load\s*\((?![^)]*SafeLoader)", file_content):
            updated = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", file_content)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Replace unsafe yaml.load() with yaml.safe_load() to block arbitrary object execution.",
                    "YAML parsing restricts loading to standard safe types.",
                )

    # 15. Python pagination bounds (PZ-PY-PAGINATION)
    if rel_path.lower().endswith(".py") and ("pagination" in low_title or "page size" in low_title):
        pag_re = re.compile(r"^([ \t]*)def\s+page_size\s*\(\s*raw\s*\)\s*:\s*\n([ \t]+)return\s+int\s*\(\s*raw\s*\)\s*$", re.MULTILINE)
        m = pag_re.search(file_content)
        if m:
            indent, body = m.groups()
            step = body[len(indent):] or "    "
            replacement = (
                f"{indent}def page_size(raw):\n"
                f"{body}try:\n"
                f"{body}{step}return max(1, min(100, int(raw)))\n"
                f"{body}except (TypeError, ValueError):\n"
                f"{body}{step}return 25"
            )
            updated = file_content[: m.start()] + replacement + file_content[m.end() :]
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Clamp requested page size between 1 and 100 and fall back to 25 on invalid values.",
                    "Page size input is bounded to [1, 100] without raising on malformed input.",
                )

    # 16. TLS certificate verification disabled (CWE-295)
    if "CWE-295" in cwe_set or "tls" in low_title or "certificate" in low_title:
        if rel_path.lower().endswith(".py") and re.search(r"verify\s*=\s*False", file_content):
            updated = re.sub(r"verify\s*=\s*False", "verify=True", file_content)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Enable HTTPS TLS certificate verification (verify=True).",
                    "Outbound HTTPS requests validate server certificates.",
                )
        if rel_path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) and re.search(r"rejectUnauthorized\s*:\s*false", file_content, re.IGNORECASE):
            updated = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", file_content, flags=re.IGNORECASE)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Enable TLS certificate verification (rejectUnauthorized: true).",
                    "TLS client validates server certificates.",
                )

    # 17. JS/TS cookie security flags (CWE-614)
    if rel_path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) and ("CWE-614" in cwe_set or "cookie" in low_title):
        updated = re.sub(r"httpOnly\s*:\s*false", "httpOnly: true", file_content, flags=re.IGNORECASE)
        updated = re.sub(r"sameSite\s*:\s*['\"]lax['\"]", "sameSite: 'strict'", updated, flags=re.IGNORECASE)
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Enforce httpOnly: true and sameSite: 'strict' on session cookies.",
                "Authentication cookies resist script access and cross-site request forgery.",
            )

    # 18. Outdated Python dependency pins in requirements*.txt (CWE-1104)
    if Path(rel_path).name.lower().startswith("requirements") and ("CWE-1104" in cwe_set or "outdated" in low_title or "flask" in low_title):
        from app.analyzers.builtin_rules import _KNOWN_PYPI_FLOORS
        pkg_match = re.search(
            r"outdated\s+python\s+package\s+([A-Za-z0-9_.-]+)\s*\([^<]*<\s*([0-9]+(?:\.[0-9]+)*)\)",
            title,
            re.IGNORECASE,
        )
        if pkg_match:
            pkg_name, title_ver = pkg_match.groups()
            floor_entry = _KNOWN_PYPI_FLOORS.get(pkg_name.lower())
            def _vtuple(v: str) -> tuple[int, ...]:
                return tuple(int(p) for p in v.split(".") if p.isdigit())
            min_ver = floor_entry[1] if (floor_entry and _vtuple(floor_entry[1]) >= _vtuple(title_ver)) else title_ver
            pkg_re = re.compile(
                rf"^([ \t]*{re.escape(pkg_name)}(?:\[[a-z0-9_,.-]+\])?[ \t]*(?:==|>=)[ \t]*)([0-9][0-9a-zA-Z._-]*)([ \t]*(?:#.*)?)$",
                re.IGNORECASE | re.MULTILINE,
            )
            updated = pkg_re.sub(rf"\g<1>{min_ver}\g<3>", file_content, count=1)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    f"Upgrade {pkg_name} pin to {min_ver} to remediate the known vulnerability.",
                    f"Requirements pin references a patched {pkg_name} release (>= {min_ver}).",
                )
        flask_re = re.compile(r"^([ \t]*flask(?:\[[a-z0-9_,.-]+\])?[ \t]*(?:==|>=)[ \t]*)(\d+)\.(\d+)\.(\d+)([ \t]*(?:#.*)?)$", re.IGNORECASE | re.MULTILINE)
        def _bump_flask(match: re.Match[str]) -> str:
            prefix, maj, mn, pt, suffix = match.groups()
            ver = (int(maj), int(mn), int(pt))
            if ver < (2, 3, 2):
                return f"{prefix}2.3.2{suffix}"
            return match.group(0)
        updated = flask_re.sub(_bump_flask, file_content)
        diff = _make_unified_diff(rel_path, file_content, updated)
        if diff:
            return (
                diff,
                "Upgrade Flask pin to 2.3.2 to remediate CVE-2023-30861.",
                "Requirements pin references a patched Flask release.",
            )

    # 19. Python DEBUG = True -> DEBUG = False (CWE-489)
    if rel_path.lower().endswith(".py") and ("CWE-489" in cwe_set or "debug" in low_title):
        if re.search(r"^\s*DEBUG\s*=\s*True\s*$", file_content, re.MULTILINE):
            updated = re.sub(r"^(\s*DEBUG\s*=\s*)True(\s*)$", r"\1False\2", file_content, flags=re.MULTILINE)
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Disable DEBUG mode in Python configuration.",
                    "Debug mode is disabled outside isolated local development.",
                )

    # 20. JS/TS hardcoded secret literal (CWE-798)
    if rel_path.lower().endswith((".js", ".jsx", ".ts", ".tsx")) and ("CWE-798" in cwe_set or "secret" in low_title):
        js_secret_re = re.compile(
            r"""^([ \t]*(?:const|let)\s+([A-Z0-9_]*(?:SECRET|API_KEY|JWT_SECRET|PASSWORD|TOKEN)[A-Z0-9_]*)\s*=\s*)(["'])[^"'\n]{6,}\3(.*)$""",
            re.IGNORECASE | re.MULTILINE,
        )
        if js_secret_re.search(file_content):
            updated = js_secret_re.sub(
                r'\1(typeof process !== "undefined" && process.env ? process.env.\2 : "")\4',
                file_content,
            )
            diff = _make_unified_diff(rel_path, file_content, updated)
            if diff:
                return (
                    diff,
                    "Remove hardcoded secret literal and load configuration from environment variables at runtime.",
                    "Static credentials are no longer embedded in client or server JavaScript source.",
                )

    return None


def _sanitize_advisory_token(value: str | None, default: str) -> str:
    """Keep only safe single-line characters from untrusted URL/parameter metadata."""
    cleaned = re.sub(r"[^A-Za-z0-9_./:-]", "", (value or "").strip())
    return cleaned[:64] or default


def build_advisory_web_patch(
    *,
    title: str,
    cwe_ids: list[str],
    target_url: str,
    method: str,
    parameter: str | None,
    rule_id: str | None,
    remediation_hint: str = "",
) -> tuple[str, str, str, list[str]]:
    """Build a framework-neutral Before/After remediation guide for black-box Website URL findings."""
    cwe_set = {c.upper() for c in cwe_ids}
    low_rule = (rule_id or "").lower()
    low_title = title.lower()
    parsed = urlparse(target_url or "")
    route_path = _sanitize_advisory_token(parsed.path or "/", "/")
    param_name = _sanitize_advisory_token(parameter, "q")
    is_https = parsed.scheme.lower() == "https"

    if "missing-security-headers" in low_rule or "CWE-693" in cwe_set or "security headers" in low_title:
        hsts_line = '+ Strict-Transport-Security: max-age=31536000; includeSubDomains\n' if is_https else ""
        guide = (
            f"# Endpoint: {method} {route_path}\n"
            "# Where to apply: Global HTTP response middleware or reverse proxy (Nginx / Apache / CDN)\n"
            "- HTTP responses omit defensive security headers\n"
            "+ X-Content-Type-Options: nosniff\n"
            "+ X-Frame-Options: DENY\n"
            "+ Content-Security-Policy: default-src 'self'\n"
            "+ Referrer-Policy: strict-origin-when-cross-origin\n"
            f"{hsts_line}"
        )
        return (
            guide,
            f"Endpoint {route_path} omits defensive HTTP response headers. Add them in your global response middleware or web server/reverse proxy config.",
            "Every HTTP response carries standard clickjacking, MIME-sniffing, and script-policy protections.",
            ["Adjust Content-Security-Policy directives if your frontend intentionally loads external scripts, fonts, or styles."],
        )

    if "insecure-cookie-flags" in low_rule or "CWE-614" in cwe_set or "CWE-1004" in cwe_set or "cookie" in low_title:
        secure_note = "+ Set-Cookie attribute: Secure (required over HTTPS)\n" if is_https else "+ Set-Cookie attribute: Secure (enable once deployed on HTTPS)\n"
        guide = (
            f"# Endpoint: {method} {route_path}\n"
            "# Where to apply: Session / authentication cookie configuration in your backend framework\n"
            "- Set-Cookie issued without HttpOnly, SameSite, or Secure attributes\n"
            "+ Set-Cookie attribute: HttpOnly (blocks document.cookie JS access)\n"
            "+ Set-Cookie attribute: SameSite=Lax (mitigates cross-site request forgery)\n"
            f"{secure_note}"
        )
        return (
            guide,
            f"Session cookies returned by {route_path} are missing defensive attributes. Enforce HttpOnly, SameSite=Lax, and Secure in your session cookie settings.",
            "Session cookies cannot be read via client-side scripts and are protected against cross-site transmission.",
            ["If your app uses cross-site SSO flows, review whether SameSite=Lax or SameSite=None; Secure is required."],
        )

    if "form-missing-csrf" in low_rule or "CWE-352" in cwe_set or "csrf" in low_title:
        guide = (
            f"# Endpoint: POST {route_path}\n"
            "# Where to apply: HTML form template & server-side POST handler for this endpoint\n"
            f'- <form method="POST" action="{route_path}"> (no anti-CSRF token field)\n'
            f'+ <form method="POST" action="{route_path}">\n'
            '+   <input type="hidden" name="csrf_token" value="<per-session-csrf-token>" />\n'
            "+ Server handler: validate submitted csrf_token against session token before processing POST; reject mismatches with HTTP 400/403\n"
        )
        return (
            guide,
            f"The POST form targeting {route_path} lacks a visible anti-CSRF token. Include a per-session CSRF token in the form and verify it server-side on submission.",
            "Cross-site forged POST requests without a valid session-bound CSRF token are rejected.",
            ["Ensure session cookies also use SameSite=Lax/Strict for defense in depth."],
        )

    if "insecure-cors" in low_rule or "CWE-942" in cwe_set or "cors" in low_title:
        guide = (
            f"# Endpoint: {method} {route_path} (Header: Origin)\n"
            "# Where to apply: CORS middleware or API gateway / reverse proxy rules\n"
            "- Access-Control-Allow-Origin reflects any request Origin or uses '*' with Access-Control-Allow-Credentials: true\n"
            "+ Validate incoming Origin against an explicit trusted allowlist (exact scheme + host + port)\n"
            "+ Only set Access-Control-Allow-Origin for allowlisted origins and add 'Vary: Origin'\n"
            "+ Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true\n"
        )
        return (
            guide,
            f"Endpoint {route_path} returned an overly permissive CORS policy. Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
            "Untrusted third-party sites cannot read authenticated API responses cross-origin.",
            ["If the endpoint is strictly public and unauthenticated, omit Access-Control-Allow-Credentials."],
        )

    if "reflected-xss" in low_rule or "CWE-79" in cwe_set or "xss" in low_title:
        guide = (
            f"# Endpoint: {method} {route_path} (Parameter: '{param_name}')\n"
            "# Where to apply: Backend view/controller or HTML template rendering this parameter\n"
            f"- Unescaped reflection of '{param_name}' directly into HTML response (raw output / unsafe template filter)\n"
            f"+ HTML-escape '{param_name}' before rendering in HTML body/attributes (enable framework auto-escaping or html-encode special chars < > & \" ')\n"
            "+ If inserted into DOM via JavaScript, assign with element.textContent instead of innerHTML\n"
            "+ Add Content-Security-Policy header (e.g. default-src 'self') as defense-in-depth\n"
        )
        return (
            guide,
            f"Query parameter '{param_name}' on {route_path} is reflected unescaped in HTML. HTML-encode the value in whichever handler or template renders this endpoint.",
            "Injected HTML/script characters in the parameter are rendered as harmless text rather than executable markup.",
            ["Also avoid raw/unescaped template filters on any user-controlled search or query inputs."],
        )

    if "open-redirect" in low_rule or "external-redirect" in low_rule or "CWE-601" in cwe_set or "redirect" in low_title:
        guide = (
            f"# Endpoint: {method} {route_path} (Parameter: '{param_name}')\n"
            "# Where to apply: Redirect handler / login-return controller serving this route\n"
            f"- Redirect directly to raw '{param_name}' value from request\n"
            f"+ Parse '{param_name}' and allow ONLY local relative paths (starts with '/' and NOT '//', with empty scheme and host)\n"
            "+ If external redirects are required, validate destination host against an explicit domain allowlist; otherwise fall back to '/'\n"
        )
        return (
            guide,
            f"Parameter '{param_name}' on {route_path} allows redirecting outside your site. Validate the redirect target to allow only local relative paths or allowlisted domains.",
            "Phishing or external open-redirect URLs are blocked and fall back to a safe internal route.",
            ["Reject protocol-relative URLs like '//evil.com' as well as full 'http(s)://' external URLs."],
        )

    if "verbose-error" in low_rule or "CWE-209" in cwe_set or "traceback" in low_title:
        guide = (
            f"# Endpoint: {method} {route_path}\n"
            "# Where to apply: Global exception handler and application runtime config\n"
            "- Interactive debug mode enabled or raw stack trace returned in HTTP response body\n"
            "+ Disable framework debug mode in deployed environments\n"
            "+ Log full exception details server-side only and return a generic error message (HTTP 400/500) to clients\n"
        )
        return (
            guide,
            f"Endpoint {route_path} exposed raw exception/debugger output. Disable debug mode and return a generic error payload while logging details server-side.",
            "Internal stack traces, file paths, and framework internals are hidden from external callers.",
            ["Verify debug flags are disabled across all environment configs and reverse proxies."],
        )

    primary_cwe = cwe_ids[0].upper() if cwe_ids else "CWE-Unknown"
    _, fallback_rem = _CWE_GUIDANCE.get(
        primary_cwe,
        (
            "Security control gap detected during black-box assessment.",
            remediation_hint or "Validate untrusted input, apply output encoding, and enforce defensive HTTP controls.",
        ),
    )
    guide = (
        f"# Endpoint: {method} {route_path} ({primary_cwe})\n"
        f"# Where to apply: Server handler or web server config serving {route_path}\n"
        f"- Current behavior flagged by {rule_id or 'web_dast'}\n"
        f"+ {fallback_rem}\n"
    )
    return (
        guide,
        f"Remediation guide for {method} {route_path}: {fallback_rem}",
        "Applying the recommended server-side or proxy control mitigates the observed black-box finding.",
        ["Black-box URL scans observe live HTTP responses only; apply this fix in the handler or server config serving this URL."],
    )


class MockLLMProvider:
    """Deterministic offline provider for tests and no-API-key demos (Spec Sec 15.2, 17.2)."""

    provider_name = "mock"
    model_name = "mock-deterministic-v1"

    def explain_finding(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        severity: str,
        path: str | None,
        start_line: int | None,
        excerpt: str,
    ) -> TriageOutput:
        cwe_label = ", ".join(cwe_ids) if cwe_ids else "CWE-Unknown"
        loc = f"{path}:{start_line}" if path else "unknown location"
        primary_cwe = cwe_ids[0].upper() if cwe_ids else ""
        impact_desc, rem_desc = _CWE_GUIDANCE.get(
            primary_cwe,
            (
                f"If exploitable, {cwe_label} at {severity} severity could weaken application security.",
                "Apply parameterized APIs, strict input/path validation, or output encoding as appropriate.",
            ),
        )
        return TriageOutput(
            explanation=(
                f"Analyzer flagged '{title}' ({cwe_label}) at {loc}. {impact_desc} "
                "Treat this as a candidate finding until verified with runtime evidence."
            ),
            impact=f"{severity} severity risk: {impact_desc}",
            remediation=rem_desc,
            priority_note=f"Prioritized by deterministic severity={severity}.",
            provider=self.provider_name,
            model=self.model_name,
            prompt_version=TRIAGE_PROMPT_VERSION,
        )

    def propose_patch(
        self,
        *,
        case_id: str | None,
        title: str,
        cwe_ids: list[str],
        allowed_file: str,
        file_content: str,
        evidence_summary: str,
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        norm_file = allowed_file.replace("\\", "/")

        if (case_id == "V01" or "auth_routes.py" in norm_file) and "f\"WHERE username = '{username}'" in file_content:
            updated = file_content.replace(
                "        # VULNERABLE (V01 / CWE-89): direct string interpolation into SQL query\n"
                "        query = (\n"
                '            "SELECT id, username, email, role FROM users "\n'
                "            f\"WHERE username = '{username}' AND password_hash = '{pwd_hash}'\"\n"
                "        )\n"
                "        user = conn.execute(query).fetchone()",
                "        user = conn.execute(\n"
                '            "SELECT id, username, email, role FROM users "\n'
                '            "WHERE username = ? AND password_hash = ?",\n'
                "            (username, pwd_hash),\n"
                "        ).fetchone()",
            )
            diff = _make_unified_diff(norm_file, file_content, updated)
            if diff:
                return BlueTeamOutput(
                    unified_diff=diff,
                    rationale="Replace string-interpolated SQL query in /login with SQLite ? parameter binding.",
                    expected_security_property="SQL injection payloads in username cannot alter query structure.",
                    assumptions=["SQLite db-api parameter binding is supported by conn.execute."],
                    confidence="HIGH",
                    needs_human=False,
                    provider=self.provider_name,
                    model=self.model_name,
                )

        if (case_id == "V02" or "admin_routes.py" in norm_file) and 'def admin_panel():' in file_content and 'session.get("role")' not in file_content:
            updated = (
                file_content.replace(
                    "from flask import Blueprint, current_app, jsonify, render_template, session",
                    "from flask import Blueprint, abort, current_app, jsonify, redirect, render_template, session, url_for",
                )
                .replace(
                    '    """Admin dashboard. VULNERABLE (V02 / CWE-287): no auth or admin role check."""\n',
                    '    """Admin dashboard. Enforces session auth and admin role."""\n'
                    '    if "user_id" not in session:\n'
                    '        return redirect(url_for("auth.login"))\n'
                    '    if session.get("role") != "admin":\n'
                    "        abort(403)\n",
                )
                .replace(
                    '    """JSON admin user listing. VULNERABLE (V02 / CWE-287): no auth or admin check."""\n',
                    '    """JSON admin user listing. Enforces session auth and admin role."""\n'
                    '    if "user_id" not in session:\n'
                    '        return jsonify({"error": "authentication required"}), 401\n'
                    '    if session.get("role") != "admin":\n'
                    '        return jsonify({"error": "admin role required"}), 403\n',
                )
            )
            diff = _make_unified_diff(norm_file, file_content, updated)
            if diff:
                return BlueTeamOutput(
                    unified_diff=diff,
                    rationale="Enforce session authentication and server-side role == 'admin' check on admin routes.",
                    expected_security_property="Unauthenticated users get 401/302 and non-admin users get 403.",
                    assumptions=["Session stores user_id and role upon login."],
                    confidence="HIGH",
                    needs_human=False,
                    provider=self.provider_name,
                    model=self.model_name,
                )

        if (case_id == "V06" or "file_routes.py" in norm_file) and "target_path = os.path.join(base_dir, filename)" in file_content:
            updated = file_content.replace(
                "import os\n",
                "import os\nfrom pathlib import Path\n",
            ).replace(
                '    base_dir = str(current_app.config.get("SAMPLE_FILES_DIR", SAMPLE_FILES_DIR))\n'
                "    # VULNERABLE (V06 / CWE-22): allows '../' path traversal outside SAMPLE_FILES_DIR\n"
                "    target_path = os.path.join(base_dir, filename)",
                '    base_dir = Path(current_app.config.get("SAMPLE_FILES_DIR", SAMPLE_FILES_DIR)).resolve()\n'
                "    target_path = (base_dir / filename).resolve()\n"
                "    if not target_path.is_relative_to(base_dir):\n"
                '        abort(403, description="Access denied.")',
            )
            diff = _make_unified_diff(norm_file, file_content, updated)
            if diff:
                return BlueTeamOutput(
                    unified_diff=diff,
                    rationale="Resolve target_path and verify is_relative_to(base_dir) to block path traversal.",
                    expected_security_property="Requests with ../ outside SAMPLE_FILES_DIR return 403.",
                    assumptions=["Python 3.9+ Path.is_relative_to is available."],
                    confidence="HIGH",
                    needs_human=False,
                    provider=self.provider_name,
                    model=self.model_name,
                )

        general = _try_general_deterministic_patch(
            rel_path=norm_file,
            cwe_ids=cwe_ids,
            title=title,
            file_content=file_content,
        )
        if general is not None:
            diff, rationale, prop = general
            return BlueTeamOutput(
                unified_diff=diff,
                rationale=rationale,
                expected_security_property=prop,
                assumptions=["Deterministic pattern fix verified against allowed file content."],
                confidence="HIGH",
                needs_human=False,
                provider=self.provider_name,
                model=self.model_name,
            )

        return BlueTeamOutput(
            unified_diff="",
            rationale=(
                "Offline mock mode has no deterministic patch template for this finding pattern. "
                "Configure a hosted LLM provider in Settings or apply manual remediation."
            ),
            expected_security_property="",
            assumptions=[],
            confidence="LOW",
            needs_human=True,
            provider=self.provider_name,
            model=self.model_name,
        )

    def propose_advisory_patch(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        target_url: str,
        method: str,
        parameter: str | None,
        rule_id: str | None,
        evidence_summary: str,
        remediation_hint: str = "",
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        diff, rationale, prop, assumptions = build_advisory_web_patch(
            title=title,
            cwe_ids=cwe_ids,
            target_url=target_url,
            method=method,
            parameter=parameter,
            rule_id=rule_id,
            remediation_hint=remediation_hint,
        )
        return BlueTeamOutput(
            unified_diff=diff,
            rationale=rationale,
            expected_security_property=prop,
            assumptions=assumptions,
            confidence="MEDIUM",
            needs_human=True,
            provider=self.provider_name,
            model=self.model_name,
        )


def _strip_json_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*\n?", "", text)
        text = re.sub(r"\n?```\s*$", "", text)
    text = text.strip()
    if not text.startswith("{"):
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    return text.strip()


def _clean_unified_diff(raw_diff: str) -> str:
    """Strip markdown fences and trailing LLM patch markers like '*** End of diff'."""
    text = (raw_diff or "").strip()
    if not text:
        return ""
    if text.startswith("```"):
        text = re.sub(r"^```(?:diff|patch)?\s*\n?", "", text)
        text = re.sub(r"\n?```\s*$", "", text)
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in {"*** Begin Patch", "*** End Patch", "*** End of diff", "*** End File"}:
            continue
        if stripped.startswith("```"):
            continue
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines).strip() + ("\n" if cleaned_lines else "")


class OpenAICompatibleLLMProvider:
    """Hosted OpenAI-compatible chat completions adapter (API key from env only)."""

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: int = 45,
        provider_label: str = "openai-compatible",
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise LLMProviderError(f"API key is required for '{provider_label}' LLM provider.")
        self._api_key = cleaned_key
        self.provider_name = provider_label
        self.model_name = (model_name or "gpt-4o-mini").strip()
        self.base_url = (base_url or "https://api.openai.com/v1").strip().rstrip("/")
        self.timeout_seconds = timeout_seconds

    def _extract_http_error(self, resp: requests.Response) -> str:
        detail = ""
        try:
            err_body = resp.json()
            if isinstance(err_body, list) and err_body:
                err_body = err_body[0]
            if isinstance(err_body, dict):
                err_obj = err_body.get("error")
                if isinstance(err_obj, dict):
                    detail = str(err_obj.get("message") or err_obj.get("code") or "")
                elif err_obj:
                    detail = str(err_obj)
                elif err_body.get("message"):
                    detail = str(err_body["message"])
        except ValueError:
            pass
        if not detail:
            detail = (resp.text or "").strip()
        detail = (redact_secrets(detail[:300]) or "").replace(self._api_key, "[REDACTED]")
        return f"HTTP {resp.status_code}" + (f": {detail}" if detail else "")

    def _post_completion(self, payload: dict) -> requests.Response:
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        return requests.post(url, headers=headers, json=payload, timeout=self.timeout_seconds)

    def _chat_json(self, messages: list[dict[str, str]]) -> dict:
        payload: dict = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
        try:
            resp = self._post_completion(payload)
            if resp.status_code == 400 and "response_format" in (resp.text or "").lower():
                fallback_payload = {k: v for k, v in payload.items() if k != "response_format"}
                resp = self._post_completion(fallback_payload)
            if resp.status_code == 404 and self.provider_name == "gemini":
                alt_model = (
                    self.model_name[len("models/") :]
                    if self.model_name.startswith("models/")
                    else f"models/{self.model_name}"
                )
                alt_resp = self._post_completion({**payload, "model": alt_model})
                if alt_resp.ok:
                    resp = alt_resp
            if not resp.ok:
                raise LLMProviderError(f"LLM API error ({self._extract_http_error(resp)})")
            content = resp.json()["choices"][0]["message"]["content"]
            return json.loads(_strip_json_fences(content))
        except LLMProviderError:
            raise
        except (requests.RequestException, KeyError, IndexError, json.JSONDecodeError) as exc:
            msg = str(exc).replace(self._api_key, "[REDACTED]")
            raise LLMProviderError(f"LLM request/JSON parse failed: {type(exc).__name__}: {msg}") from exc

    def list_models(self) -> list[str]:
        """Fetch available model IDs from the OpenAI-compatible /models endpoint."""
        url = f"{self.base_url}/models"
        headers = {"Authorization": f"Bearer {self._api_key}"}
        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if not resp.ok:
                raise LLMProviderError(f"Failed to list models ({self._extract_http_error(resp)})")
            data = resp.json()
            return sorted(
                str(item["id"])
                for item in (data.get("data") or [])
                if isinstance(item, dict) and item.get("id")
            )
        except LLMProviderError:
            raise
        except (requests.RequestException, ValueError, KeyError) as exc:
            msg = str(exc).replace(self._api_key, "[REDACTED]")
            raise LLMProviderError(f"Failed to list models: {type(exc).__name__}: {msg}") from exc

    def test_connection(self) -> dict[str, str]:
        """Verify live API key, base URL, and model reachability with a minimal prompt."""
        data = self._chat_json(
            [
                {"role": "system", "content": "Reply strictly with JSON: {\"ok\": true}."},
                {"role": "user", "content": "ping"},
            ]
        )
        return {
            "status": "ok",
            "provider": self.provider_name,
            "model": self.model_name,
            "base_url": self.base_url,
            "reply": str(data),
        }

    def explain_finding(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        severity: str,
        path: str | None,
        start_line: int | None,
        excerpt: str,
    ) -> TriageOutput:
        redacted = redact_secrets(excerpt) or ""
        messages = build_triage_messages(
            title=title,
            cwe_ids=cwe_ids,
            severity=severity,
            path=path,
            start_line=start_line,
            redacted_excerpt=redacted,
        )
        for attempt in range(2):
            data = self._chat_json(messages)
            try:
                return TriageOutput(**data, provider=self.provider_name, model=self.model_name)
            except ValidationError as exc:
                if attempt == 1:
                    raise LLMProviderError(f"Invalid triage schema from LLM: {exc}") from exc
                messages.append({"role": "user", "content": f"Fix JSON schema error: {exc}"})
        raise LLMProviderError("Unreachable triage failure.")

    def propose_patch(
        self,
        *,
        case_id: str | None,
        title: str,
        cwe_ids: list[str],
        allowed_file: str,
        file_content: str,
        evidence_summary: str,
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        redacted_code = redact_secrets(file_content) or ""
        redacted_evidence = redact_secrets(evidence_summary) or ""
        messages = build_blue_team_messages(
            title=title,
            cwe_ids=cwe_ids,
            allowed_file=allowed_file,
            file_content=redacted_code,
            evidence_summary=redacted_evidence,
            previous_failure=previous_failure,
        )
        for attempt in range(2):
            data = self._chat_json(messages)
            if isinstance(data, dict) and isinstance(data.get("unified_diff"), str):
                data["unified_diff"] = _clean_unified_diff(data["unified_diff"])
            try:
                return BlueTeamOutput(**data, provider=self.provider_name, model=self.model_name)
            except ValidationError as exc:
                if attempt == 1:
                    raise LLMProviderError(f"Invalid Blue-Team schema from LLM: {exc}") from exc
                messages.append({"role": "user", "content": f"Fix JSON schema error: {exc}"})
        raise LLMProviderError("Unreachable Blue-Team failure.")

    def propose_advisory_patch(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        target_url: str,
        method: str,
        parameter: str | None,
        rule_id: str | None,
        evidence_summary: str,
        remediation_hint: str = "",
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        redacted_evidence = redact_secrets(evidence_summary) or ""
        messages = build_advisory_blue_team_messages(
            title=title,
            cwe_ids=cwe_ids,
            target_url=target_url,
            method=method,
            parameter=parameter,
            rule_id=rule_id,
            evidence_summary=redacted_evidence,
            remediation_hint=remediation_hint,
            previous_failure=previous_failure,
        )
        for attempt in range(2):
            data = self._chat_json(messages)
            if isinstance(data, dict) and isinstance(data.get("unified_diff"), str):
                data["unified_diff"] = _clean_unified_diff(data["unified_diff"])
            try:
                out = BlueTeamOutput(**data, provider=self.provider_name, model=self.model_name)
                if not out.unified_diff.strip():
                    diff, rationale, prop, assumptions = build_advisory_web_patch(
                        title=title,
                        cwe_ids=cwe_ids,
                        target_url=target_url,
                        method=method,
                        parameter=parameter,
                        rule_id=rule_id,
                        remediation_hint=remediation_hint,
                    )
                    out.unified_diff = diff
                    out.rationale = out.rationale or rationale
                    out.expected_security_property = out.expected_security_property or prop
                    out.assumptions = out.assumptions or assumptions
                out.needs_human = True
                return out
            except ValidationError as exc:
                if attempt == 1:
                    raise LLMProviderError(f"Invalid Blue-Team advisory schema from LLM: {exc}") from exc
                messages.append({"role": "user", "content": f"Fix JSON schema error: {exc}"})
        raise LLMProviderError("Unreachable advisory Blue-Team failure.")


PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "groq": {
        "key_env": "PATCHZERO_GROQ_API_KEY",
        "model_env": "PATCHZERO_GROQ_MODEL",
        "base_url_env": "PATCHZERO_GROQ_BASE_URL",
        "default_model": "openai/gpt-oss-120b",
        "default_base_url": "https://api.groq.com/openai/v1",
    },
    "gemini": {
        "key_env": "PATCHZERO_GEMINI_API_KEY",
        "model_env": "PATCHZERO_GEMINI_MODEL",
        "base_url_env": "PATCHZERO_GEMINI_BASE_URL",
        "default_model": "gemini-2.5-flash",
        "default_base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
    },
    "openai-compatible": {
        "key_env": "PATCHZERO_LLM_API_KEY",
        "model_env": "PATCHZERO_LLM_MODEL",
        "base_url_env": "PATCHZERO_LLM_BASE_URL",
        "default_model": "gpt-4o-mini",
        "default_base_url": "https://api.openai.com/v1",
    },
}


def resolve_provider_settings(provider_name: str) -> dict[str, str]:
    """Resolve provider API key, model, and base URL from environment variables."""
    norm = (provider_name or "mock").strip().lower()
    if norm in {"mock", ""}:
        return {"provider": "mock", "api_key": "", "model": "mock-deterministic-v1", "base_url": ""}
    if norm in {"openai", "hosted"}:
        norm = "openai-compatible"
    if norm not in PROVIDER_PRESETS:
        raise LLMProviderError(f"Unsupported LLM provider: {provider_name}")

    preset = PROVIDER_PRESETS[norm]
    api_key = os.environ.get(preset["key_env"], "").strip()
    if not api_key:
        generic_key = os.environ.get("PATCHZERO_LLM_API_KEY", "").strip()
        if norm == "groq" and generic_key.startswith("gsk_"):
            api_key = generic_key
        elif norm == "gemini" and generic_key.startswith("AIza"):
            api_key = generic_key

    model = os.environ.get(preset["model_env"], "").strip() or preset["default_model"]
    base_url = os.environ.get(preset["base_url_env"], "").strip() or preset["default_base_url"]
    return {
        "provider": norm,
        "api_key": api_key,
        "model": model,
        "base_url": base_url,
    }


class FallbackLLMProvider:
    """Tries a primary LLM provider and automatically falls back on LLMProviderError."""

    def __init__(self, primary: LLMProvider, fallback: LLMProvider) -> None:
        self.primary = primary
        self.fallback = fallback
        self.provider_name = f"{primary.provider_name} -> {fallback.provider_name}"
        self.model_name = primary.model_name

    def explain_finding(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        severity: str,
        path: str | None,
        start_line: int | None,
        excerpt: str,
    ) -> TriageOutput:
        try:
            return self.primary.explain_finding(
                title=title,
                cwe_ids=cwe_ids,
                severity=severity,
                path=path,
                start_line=start_line,
                excerpt=excerpt,
            )
        except LLMProviderError:
            return self.fallback.explain_finding(
                title=title,
                cwe_ids=cwe_ids,
                severity=severity,
                path=path,
                start_line=start_line,
                excerpt=excerpt,
            )

    def propose_patch(
        self,
        *,
        case_id: str | None,
        title: str,
        cwe_ids: list[str],
        allowed_file: str,
        file_content: str,
        evidence_summary: str,
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        try:
            return self.primary.propose_patch(
                case_id=case_id,
                title=title,
                cwe_ids=cwe_ids,
                allowed_file=allowed_file,
                file_content=file_content,
                evidence_summary=evidence_summary,
                previous_failure=previous_failure,
            )
        except LLMProviderError:
            return self.fallback.propose_patch(
                case_id=case_id,
                title=title,
                cwe_ids=cwe_ids,
                allowed_file=allowed_file,
                file_content=file_content,
                evidence_summary=evidence_summary,
                previous_failure=previous_failure,
            )

    def propose_advisory_patch(
        self,
        *,
        title: str,
        cwe_ids: list[str],
        target_url: str,
        method: str,
        parameter: str | None,
        rule_id: str | None,
        evidence_summary: str,
        remediation_hint: str = "",
        previous_failure: str | None = None,
    ) -> BlueTeamOutput:
        try:
            return self.primary.propose_advisory_patch(
                title=title,
                cwe_ids=cwe_ids,
                target_url=target_url,
                method=method,
                parameter=parameter,
                rule_id=rule_id,
                evidence_summary=evidence_summary,
                remediation_hint=remediation_hint,
                previous_failure=previous_failure,
            )
        except LLMProviderError:
            return self.fallback.propose_advisory_patch(
                title=title,
                cwe_ids=cwe_ids,
                target_url=target_url,
                method=method,
                parameter=parameter,
                rule_id=rule_id,
                evidence_summary=evidence_summary,
                remediation_hint=remediation_hint,
                previous_failure=previous_failure,
            )


def _build_single_provider(selected: str) -> LLMProvider:
    cfg = resolve_provider_settings(selected)
    if cfg["provider"] == "mock":
        return MockLLMProvider()
    return OpenAICompatibleLLMProvider(
        api_key=cfg["api_key"],
        model_name=cfg["model"],
        base_url=cfg["base_url"],
        provider_label=cfg["provider"],
    )


def get_llm_provider(provider_name: str | None = None, fallback_name: str | None = None) -> LLMProvider:
    """Factory returning configured LLM provider (with optional fallback); defaults to MockLLMProvider."""
    selected = (provider_name or os.environ.get("PATCHZERO_LLM_PROVIDER", "mock")).strip().lower()
    primary = _build_single_provider(selected)

    if fallback_name is not None:
        fb_raw = fallback_name.strip().lower()
    elif provider_name is None:
        fb_raw = os.environ.get("PATCHZERO_LLM_FALLBACK_PROVIDER", "none").strip().lower()
    else:
        fb_raw = "none"

    if fb_raw in {"", "none", "off", "false"} or fb_raw == selected:
        return primary

    fallback = _build_single_provider(fb_raw)
    return FallbackLLMProvider(primary, fallback)
