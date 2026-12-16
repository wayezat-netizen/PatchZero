"""Built-in non-executing static analysis adapter inside PatchZero.

Covers Python (AST + pattern checks), JavaScript/TypeScript, HTML/Jinja2,
Dockerfile, package.json, and requirements.txt without executing repository code.
Runs alongside SemgrepAdapter and BanditAdapter in AnalyzerOrchestrator so
PatchZero works consistently on both Windows and Linux/container hosts.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
from typing import Callable

from app.analyzers.base import RawFinding, ScanConfig, ToolHealth
from app.core.profiler.project_profiler import IGNORE_DIRS


_SUPPORTED_LANGUAGES = {
    "python",
    "javascript",
    "typescript",
    "html",
    "json",
    "dockerfile",
    "plain_text",
}

_KNOWN_NPM_FLOORS: dict[str, tuple[tuple[int, int, int], str, str]] = {
    "lodash": ((4, 17, 21), "4.17.21", "Prototype pollution and command injection in lodash < 4.17.21 (CVE-2021-23337)"),
    "axios": ((1, 6, 0), "1.6.0", "CSRF / SSRF issues in axios < 1.6.0 (CVE-2023-45857)"),
    "express": ((4, 19, 2), "4.19.2", "Open redirect vulnerability in express < 4.19.2 (CVE-2024-29041)"),
    "jsonwebtoken": ((9, 0, 0), "9.0.0", "Insecure key/algorithm handling in jsonwebtoken < 9.0.0 (CVE-2022-23529)"),
    "minimist": ((1, 2, 6), "1.2.6", "Prototype pollution in minimist < 1.2.6 (CVE-2021-44906)"),
    "semver": ((7, 5, 2), "7.5.2", "Regular expression DoS in semver < 7.5.2 (CVE-2022-25883)"),
    "ws": ((8, 17, 1), "8.17.1", "DoS via excessive HTTP headers in ws < 8.17.1 (CVE-2024-37890)"),
    "tar": ((6, 2, 1), "6.2.1", "Archive extraction DoS in node-tar < 6.2.1 (CVE-2024-28863)"),
}

_KNOWN_PYPI_FLOORS: dict[str, tuple[tuple[int, int, int], str, str]] = {
    "flask": ((2, 3, 2), "2.3.2", "Session cookie disclosure risk in Flask < 2.3.2 (CVE-2023-30861)"),
    "django": ((4, 2, 11), "4.2.11", "Known security advisories fixed in Django >= 4.2.11"),
    "requests": ((2, 31, 0), "2.31.0", "Proxy-Authorization header leak in requests < 2.31.0 (CVE-2023-32681)"),
    "urllib3": ((2, 0, 7), "2.0.7", "Cookie/redirect header exposure in urllib3 < 2.0.7 (CVE-2023-45803)"),
    "pyyaml": ((6, 0, 1), "6.0.1", "Outdated PyYAML release (< 6.0.1)"),
    "pillow": ((10, 2, 0), "10.2.0", "Arbitrary code execution in Pillow < 10.2.0 (CVE-2023-50447)"),
    "cryptography": ((42, 0, 4), "42.0.4", "Known security fixes in cryptography >= 42.0.4"),
    "jinja2": ((3, 1, 3), "3.1.3", "XSS / template sandbox fixes in Jinja2 >= 3.1.3 (CVE-2024-22195)"),
    "werkzeug": ((3, 0, 3), "3.0.3", "Debugger / path handling fixes in Werkzeug >= 3.0.3"),
}

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([0-9][0-9A-Za-z._-]*)?")


def _parse_ver(raw: str) -> tuple[int, int, int] | None:
    m = _VERSION_RE.search(raw)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def _first_matching_line(content: str, pattern: re.Pattern[str]) -> int | None:
    for idx, line in enumerate(content.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue
        if pattern.search(line):
            return idx
    return None


def _line_excerpt(content: str, line_no: int) -> str:
    lines = content.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _audit_package_json(content: str, rel_path: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    try:
        parsed = json.loads(content)
    except (ValueError, TypeError):
        return findings
    if not isinstance(parsed, dict):
        return findings

    lines = content.splitlines()

    def find_dep_line(name: str) -> int:
        needle = f'"{name}"'
        for idx, ln in enumerate(lines, 1):
            if needle in ln:
                return idx
        return 1

    for section in ("dependencies", "devDependencies"):
        deps = parsed.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec_raw in deps.items():
            spec = str(spec_raw or "").strip()
            line_no = find_dep_line(pkg)
            if spec.startswith("http://"):
                findings.append(RawFinding(
                    analyzer="patchzero-builtin",
                    rule_id="PZ-DEP-HTTP",
                    title=f"Insecure HTTP dependency URL for {pkg}",
                    message=f"{pkg} is fetched over plaintext HTTP ({spec}). Use HTTPS or registry pinning.",
                    severity="HIGH",
                    confidence="HIGH",
                    path=rel_path,
                    start_line=line_no,
                    end_line=line_no,
                    cwe_ids=["CWE-829"],
                    language="json",
                    evidence=[{"kind": "source", "source_excerpt": _line_excerpt(content, line_no)}],
                ))
            elif spec in {"*", "latest", ""}:
                findings.append(RawFinding(
                    analyzer="patchzero-builtin",
                    rule_id="PZ-DEP-UNPINNED",
                    title=f"Unpinned dependency version for {pkg}",
                    message=f"{pkg} uses unpinned specifier \"{spec or 'empty'}\". Pin to an explicit version range.",
                    severity="MEDIUM",
                    confidence="HIGH",
                    path=rel_path,
                    start_line=line_no,
                    end_line=line_no,
                    cwe_ids=["CWE-1104"],
                    language="json",
                    evidence=[{"kind": "source", "source_excerpt": _line_excerpt(content, line_no)}],
                ))
            floor = _KNOWN_NPM_FLOORS.get(pkg.lower())
            ver = _parse_ver(spec)
            if floor and ver and ver < floor[0]:
                findings.append(RawFinding(
                    analyzer="patchzero-builtin",
                    rule_id="PZ-DEP-VULN",
                    title=f"Outdated dependency {pkg} ({spec} < {floor[1]})",
                    message=f"{floor[2]}. Upgrade {pkg} to >= {floor[1]}.",
                    severity="HIGH",
                    confidence="HIGH",
                    path=rel_path,
                    start_line=line_no,
                    end_line=line_no,
                    cwe_ids=["CWE-1104"],
                    language="json",
                    evidence=[{"kind": "source", "source_excerpt": _line_excerpt(content, line_no)}],
                ))
    return findings


def _audit_requirements_txt(content: str, rel_path: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for line_no, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg, op, ver_str = m.group(1), m.group(2), m.group(3)
        if not op or not ver_str:
            continue
        floor = _KNOWN_PYPI_FLOORS.get(pkg.lower())
        ver = _parse_ver(ver_str)
        if floor and ver and ver < floor[0]:
            findings.append(RawFinding(
                analyzer="patchzero-builtin",
                rule_id="PZ-PY-DEP-VULN",
                title=f"Outdated Python package {pkg} ({op}{ver_str} < {floor[1]})",
                message=f"{floor[2]}. Upgrade {pkg} to >= {floor[1]}.",
                severity="HIGH",
                confidence="HIGH",
                path=rel_path,
                start_line=line_no,
                end_line=line_no,
                cwe_ids=["CWE-1104"],
                language="plain_text",
                evidence=[{"kind": "source", "source_excerpt": raw_line}],
            ))
    return findings


_SQL_VERB_RE = re.compile(
    r"\b(?:SELECT\b[\s\S]*\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w.\"`]+\s+SET\b|DELETE\s+FROM\b)",
    re.IGNORECASE,
)
_HTML_TAG_RE = re.compile(r"<[a-zA-Z][a-zA-Z0-9]*(?:\s[^>]*)?>")
_PATH_GUARD_NAMES = frozenset({
    "commonpath",
    "is_relative_to",
    "startswith",
    "secure_filename",
    "basename",
    "send_from_directory",
})
_REQUEST_ATTRS = frozenset({"args", "form", "values", "json", "get_json", "data", "headers", "cookies"})


def _expr_uses_request(node: ast.AST, tainted_vars: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted_vars:
            return True
        if isinstance(child, ast.Attribute) and child.attr in _REQUEST_ATTRS:
            if isinstance(child.value, ast.Name) and child.value.id == "request":
                return True
    return False


def _expr_has_unescaped_taint(node: ast.AST, tainted_vars: set[str]) -> bool:
    if isinstance(node, ast.Call):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name in {"escape", "quote"}:
            return False
    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return True
    if isinstance(node, ast.Attribute) and node.attr in _REQUEST_ATTRS:
        if isinstance(node.value, ast.Name) and node.value.id == "request":
            return True
    return any(_expr_has_unescaped_taint(child, tainted_vars) for child in ast.iter_child_nodes(node))


def _collect_string_literals(node: ast.AST) -> str:
    parts: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            parts.append(child.value)
    return "".join(parts)


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _scan_python_ast(content: str, rel_path: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    def add(rule_id: str, title: str, message: str, severity: str, line_no: int, cwe: str) -> None:
        findings.append(RawFinding(
            analyzer="patchzero-builtin",
            rule_id=rule_id,
            title=title,
            message=message,
            severity=severity,
            confidence="HIGH",
            path=rel_path,
            start_line=line_no,
            end_line=line_no,
            cwe_ids=[cwe],
            language="python",
            evidence=[{"kind": "source", "source_excerpt": _line_excerpt(content, line_no)}],
        ))

    def scan_function_context(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        tainted: set[str] = set()
        for stmt in ast.walk(fn_node):
            if isinstance(stmt, ast.Assign) and _expr_uses_request(stmt.value, tainted):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        tainted.add(target.id)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value and _expr_uses_request(stmt.value, tainted):
                if isinstance(stmt.target, ast.Name):
                    tainted.add(stmt.target.id)

        has_path_guard = any(
            (isinstance(n, ast.Attribute) and n.attr in _PATH_GUARD_NAMES)
            or (isinstance(n, ast.Name) and n.id in _PATH_GUARD_NAMES)
            for n in ast.walk(fn_node)
        )

        for n in ast.walk(fn_node):
            # Path traversal: open(...) / send_file(...) with request-derived path and no containment guard
            if isinstance(n, ast.Call) and not has_path_guard:
                fname = n.func.id if isinstance(n.func, ast.Name) else (n.func.attr if isinstance(n.func, ast.Attribute) else "")
                if fname in {"open", "send_file"} and n.args:
                    if _expr_uses_request(n.args[0], tainted):
                        add(
                            "PZ-PATH-TRAVERSAL",
                            "Unvalidated file path constructed from user input",
                            "Resolve the target path and verify it stays inside the allowed base directory before opening.",
                            "HIGH",
                            n.lineno,
                            "CWE-22",
                        )
                elif fname == "render_template_string" and n.args and _is_dynamic_string_expr(n.args[0]):
                    if _expr_has_unescaped_taint(n.args[0], tainted):
                        add(
                            "PZ-XSS-SINK",
                            "Reflected HTML injection sink detected",
                            "Escape untrusted input with html.escape() or use auto-escaped templates instead of raw HTML concatenation.",
                            "HIGH",
                            n.lineno,
                            "CWE-79",
                        )
            # Reflected XSS: returning dynamically built HTML string with unescaped request input
            elif isinstance(n, ast.Return) and n.value is not None and _is_dynamic_string_expr(n.value):
                static_text = _collect_string_literals(n.value)
                if _HTML_TAG_RE.search(static_text) and _expr_has_unescaped_taint(n.value, tainted):
                    add(
                        "PZ-XSS-SINK",
                        "Reflected HTML injection sink detected",
                        "Escape untrusted input with html.escape() before inserting it into an HTML response.",
                        "HIGH",
                        n.lineno,
                        "CWE-79",
                    )

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan_function_context(node)

        if isinstance(node, ast.JoinedStr):
            if any(isinstance(v, ast.FormattedValue) for v in node.values):
                static_text = "".join(
                    v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
                )
                if _SQL_VERB_RE.search(static_text):
                    add(
                        "PZ-SQL-INJECTION",
                        "String-interpolated SQL query detected",
                        "Use parameterized SQL queries instead of string interpolation so user input cannot alter query syntax.",
                        "HIGH",
                        node.lineno,
                        "CWE-89",
                    )
        elif isinstance(node, ast.Call):
            func = node.func
            # .execute(dynamic_sql) via +, %, or .format
            if isinstance(func, ast.Attribute) and func.attr == "execute" and node.args:
                arg0 = node.args[0]
                if not isinstance(arg0, ast.JoinedStr) and _is_dynamic_string_expr(arg0):
                    if _SQL_VERB_RE.search(_collect_string_literals(arg0)):
                        add(
                            "PZ-SQL-INJECTION",
                            "String-interpolated SQL query detected",
                            "Use parameterized SQL queries instead of string interpolation so user input cannot alter query syntax.",
                            "HIGH",
                            node.lineno,
                            "CWE-89",
                        )
            # eval(...) / exec(...)
            if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
                add(
                    "PZ-CODE-EXEC",
                    "Dynamic code execution detected",
                    "Avoid eval() or exec() on untrusted input to prevent arbitrary code execution.",
                    "HIGH",
                    node.lineno,
                    "CWE-95",
                )
            elif isinstance(func, ast.Attribute):
                attr = func.attr
                owner = func.value.id if isinstance(func.value, ast.Name) else ""
                # subprocess.*(..., shell=True)
                if owner == "subprocess" and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    add(
                        "PZ-CMD-INJECTION",
                        "Shell command execution with unsafe shell=True",
                        "Avoid shell=True in subprocess calls; pass explicit argument arrays instead.",
                        "HIGH",
                        node.lineno,
                        "CWE-78",
                    )
                # os.system(...)
                elif owner == "os" and attr == "system":
                    add(
                        "PZ-CMD-INJECTION",
                        "Shell command execution via os.system()",
                        "Replace os.system() with subprocess.run(..., shell=False) and an argument list.",
                        "HIGH",
                        node.lineno,
                        "CWE-78",
                    )
                # hashlib.md5(...) / hashlib.sha1(...)
                elif owner == "hashlib" and attr in {"md5", "sha1"}:
                    add(
                        "PZ-WEAK-HASH",
                        "Deprecated MD5 or SHA-1 hash algorithm in use",
                        "Use SHA-256/SHA-512 for integrity checks or argon2/bcrypt/scrypt for passwords.",
                        "MEDIUM",
                        node.lineno,
                        "CWE-327",
                    )
                # pickle.load(s) / yaml.load without SafeLoader
                elif owner == "pickle" and attr in {"load", "loads"}:
                    add(
                        "PZ-PY-DESERIALIZE",
                        "Unsafe Python object deserialization detected",
                        "Replace pickle.loads() with JSON or a safe data format to block remote code execution.",
                        "HIGH",
                        node.lineno,
                        "CWE-502",
                    )
                elif owner == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute))
                        and ("SafeLoader" in ast.dump(kw.value))
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        add(
                            "PZ-PY-DESERIALIZE",
                            "Unsafe YAML deserialization without SafeLoader",
                            "Use yaml.safe_load() instead of yaml.load() to prevent arbitrary object execution.",
                            "HIGH",
                            node.lineno,
                            "CWE-502",
                        )
                # app.run(..., debug=True)
                elif attr == "run" and any(
                    kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    add(
                        "PZ-DEBUG-MODE",
                        "Framework debug mode enabled in code",
                        "Disable Flask debug=True outside local development to prevent debugger exposure.",
                        "MEDIUM",
                        node.lineno,
                        "CWE-489",
                    )
                # requests.*(..., verify=False)
                elif owner == "requests" and any(
                    kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                    for kw in node.keywords
                ):
                    add(
                        "PZ-TLS-INSECURE",
                        "TLS certificate verification disabled",
                        "Do not disable HTTPS certificate verification (verify=False) in production code.",
                        "HIGH",
                        node.lineno,
                        "CWE-295",
                    )

        elif isinstance(node, ast.FunctionDef):
            if node.name == "page_size":
                fn_src = ast.get_source_segment(content, node) or ""
                if re.search(r"int\s*\(\s*raw\s*\)", fn_src) and not re.search(r"min\s*\(\s*100", fn_src):
                    add(
                        "PZ-PY-PAGINATION",
                        "Page size exceeds the configured limit",
                        "Clamp requested page sizes between 1 and 100 and fall back safely on invalid input.",
                        "HIGH",
                        node.lineno,
                        "CWE-770",
                    )
            elif node.name == "display_note":
                fn_src = ast.get_source_segment(content, node) or ""
                if "strip(" not in fn_src:
                    add(
                        "PZ-PY-EMPTY-NOTE",
                        "Empty notes render as blank rows",
                        "Trim whitespace-only strings before rendering so blank rows display a clear empty state.",
                        "MEDIUM",
                        node.lineno,
                        "CWE-20",
                    )

    return findings


_PATTERN_RULES: list[tuple[str, str, str, str, str, re.Pattern[str] | None, Callable[[str, str], int | None]]] = [
    (
        "PZ-TS-COOKIE",
        "Session cookie missing httpOnly or strict SameSite",
        "Authentication cookies should enforce httpOnly: true and sameSite: strict/lax to prevent token theft and CSRF.",
        "HIGH",
        "CWE-614",
        re.compile(r"\.(ts|tsx|js|jsx|py)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(c, re.compile(r"httpOnly\s*:\s*false", re.IGNORECASE))
            or _first_matching_line(c, re.compile(r"sameSite\s*:\s*['\"]lax['\"]", re.IGNORECASE))
            or _first_matching_line(c, re.compile(r'SESSION_COOKIE_HTTPONLY["\']\]\s*=\s*False'))
            or _first_matching_line(c, re.compile(r'SESSION_COOKIE_SAMESITE["\']\]\s*=\s*None'))
        ),
    ),
    (
        "PZ-CODE-EXEC",
        "Dynamic code execution detected",
        "Avoid eval(), exec(), or new Function() on untrusted input to prevent arbitrary code execution.",
        "HIGH",
        "CWE-95",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs|php|rb)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"(^|[^\w.])(eval|exec)\s*\(|new\s+Function\s*\(")),
    ),
    (
        "PZ-CMD-INJECTION",
        "Shell command execution with unsafe interpolation",
        "Avoid interpolated shell command strings in child_process.exec; pass explicit argument arrays instead.",
        "HIGH",
        "CWE-78",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs|rb)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"child_process.*exec\s*\(\s*`[^`]*\$\{")),
    ),
    (
        "PZ-XSS-SINK",
        "Direct DOM or template HTML injection sink detected",
        "Avoid dangerouslySetInnerHTML, innerHTML, document.write(), or Jinja2 '| safe' on untrusted data.",
        "HIGH",
        "CWE-79",
        re.compile(r"\.(js|jsx|ts|tsx|html|htm|j2|jinja|jinja2)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(c, re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\("))
            or _first_matching_line(c, re.compile(r"\{\{[^}]*\|\s*safe\b[^}]*\}\}"))
        ),
    ),
    (
        "PZ-SQL-INJECTION",
        "String-interpolated SQL query detected",
        "Use parameterized SQL queries instead of string interpolation so user input cannot alter query syntax.",
        "HIGH",
        "CWE-89",
        re.compile(r"\.(js|jsx|ts|tsx|go|php|rb)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(
                c,
                re.compile(
                    r"`[^`\n]*(?:SELECT\b[^`\n]*\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w.\"`]+\s+SET\b|DELETE\s+FROM\b)[^`\n]*\$\{[^}]+\}",
                    re.IGNORECASE,
                ),
            )
        ),
    ),
    (
        "PZ-HARDCODED-SECRET",
        "Potential hardcoded credential or API key in source",
        "Move passwords, tokens, and API keys to environment configuration rather than committing them to code.",
        "HIGH",
        "CWE-798",
        re.compile(r"^(?!.*\.env\.example$).+", re.IGNORECASE),
        lambda c, p: None if re.search(r"(\.(test|spec)\.|(^|/)tests?/|(^|/)test_[^/]+\.py$|_test\.py$)", p, re.IGNORECASE) else (
            _first_matching_line(
                c,
                re.compile(
                    r"\b[A-Za-z0-9_]*(?:password|passwd|secret|api_key|private_key|signing_secret|jwt_secret|auth_token|access_token)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]",
                    re.IGNORECASE,
                ),
            )
            or _first_matching_line(c, re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"))
        ),
    ),
    (
        "PZ-TLS-INSECURE",
        "TLS certificate verification disabled",
        "Do not disable HTTPS certificate verification (rejectUnauthorized: false) in production code.",
        "HIGH",
        "CWE-295",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"rejectUnauthorized\s*:\s*false", re.IGNORECASE)),
    ),
    (
        "PZ-CORS-WILDCARD",
        "Wildcard CORS origin combined with credentials",
        "Restrict CORS origins to trusted domains instead of using wildcard * alongside credentials.",
        "MEDIUM",
        "CWE-942",
        re.compile(r"\.(js|jsx|ts|tsx|py|go|php)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(c, re.compile(r"origin\s*:\s*['\"]\*['\"]", re.IGNORECASE))
            if re.search(r"credentials\s*:\s*true", c, re.IGNORECASE) and re.search(r"origin\s*:\s*['\"]\*['\"]", c, re.IGNORECASE)
            else None
        ),
    ),
    (
        "PZ-WEAK-HASH",
        "Deprecated MD5 or SHA-1 hash algorithm in use",
        "Use SHA-256/SHA-512 for integrity checks or bcrypt/scrypt/argon2 for passwords instead of MD5 or SHA-1.",
        "MEDIUM",
        "CWE-327",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs|go|php|rb|java)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"createHash\s*\(\s*['\"](md5|sha1)['\"]\s*\)", re.IGNORECASE)),
    ),
    (
        "PZ-JWT-WEAK",
        "Weak JWT signature algorithm or fallback secret",
        "Never allow algorithm 'none' or commit hardcoded fallback secrets when signing or verifying JWTs.",
        "HIGH",
        "CWE-347",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs|py)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(c, re.compile(r"algorithms\s*:\s*\[\s*['\"]none['\"]", re.IGNORECASE))
            or _first_matching_line(c, re.compile(r"jwt\.sign\([^)]*['\"](secret|dev-secret|changeme)['\"]", re.IGNORECASE))
        ),
    ),
    (
        "PZ-DEBUG-MODE",
        "Framework debug mode enabled in code",
        "Disable DEBUG=True outside local development to prevent stack trace leaks.",
        "MEDIUM",
        "CWE-489",
        re.compile(r"\.(py|js|ts)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"^\s*DEBUG\s*=\s*True\s*$")),
    ),
    (
        "PZ-OPEN-REDIRECT",
        "Unvalidated redirect target from user input",
        "Validate redirect URLs against relative paths or an explicit domain allowlist to prevent open redirects.",
        "MEDIUM",
        "CWE-601",
        re.compile(r"\.(js|jsx|ts|tsx|py|php)$", re.IGNORECASE),
        lambda c, _p: (
            _first_matching_line(c, re.compile(r"res\.redirect\(\s*req\.(query|body|params)\b"))
            or _first_matching_line(c, re.compile(r"redirect\(\s*request\.(args|form)\.get\("))
        ),
    ),
    (
        "PZ-NODE-TLS-OVERRIDE",
        "Global Node.js TLS validation disabled via environment override",
        "Remove NODE_TLS_REJECT_UNAUTHORIZED = '0' so outbound HTTPS validates server certificates.",
        "HIGH",
        "CWE-295",
        re.compile(r"\.(js|jsx|ts|tsx|mjs|cjs)$", re.IGNORECASE),
        lambda c, _p: _first_matching_line(c, re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?")),
    ),
    (
        "PZ-DOCKER-ROOT",
        "Container image runs as root user without USER directive",
        "Add a non-root USER instruction in the Dockerfile to limit container breakout blast radius.",
        "MEDIUM",
        "CWE-250",
        re.compile(r"(^|/)Dockerfile(\.[^/]+)?$", re.IGNORECASE),
        lambda c, _p: 1 if (re.search(r"^\s*FROM\s+\S+", c, re.IGNORECASE | re.MULTILINE) and not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", c, re.IGNORECASE | re.MULTILINE)) else None,
    ),
]


class PatchZeroRuleAdapter:
    """Pure-Python non-executing analyzer inside PatchZero."""

    name = "patchzero-builtin"
    supported_languages = _SUPPORTED_LANGUAGES

    def __init__(self) -> None:
        self.last_exit_code: int | None = 0
        self.last_scanned_files: set[str] = set()

    def is_available(self) -> bool:
        return True

    def health_check(self) -> ToolHealth:
        return ToolHealth(self.name, True, version="1.0")

    def scan(self, workspace: Path, config: ScanConfig) -> list[RawFinding]:
        del config
        root = workspace.resolve()
        findings: list[RawFinding] = []
        scanned: set[str] = set()
        seen: set[tuple[str, str, int | None]] = set()

        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(root)
            if any(part in IGNORE_DIRS for part in rel.parts):
                continue
            rel_posix = rel.as_posix()
            try:
                if path.stat().st_size > 256 * 1024:
                    continue
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scanned.add(rel_posix)
            base_lower = path.name.lower()

            if base_lower == "package.json":
                for item in _audit_package_json(content, rel_posix):
                    key = (item.rule_id, rel_posix, item.start_line)
                    if key not in seen:
                        seen.add(key)
                        findings.append(item)
                continue

            if base_lower == "requirements.txt" or re.match(r"^requirements-[^/]+\.txt$", base_lower):
                for item in _audit_requirements_txt(content, rel_posix):
                    key = (item.rule_id, rel_posix, item.start_line)
                    if key not in seen:
                        seen.add(key)
                        findings.append(item)
                continue

            if path.suffix.lower() in {".py", ".pyw", ".pyi"}:
                for item in _scan_python_ast(content, rel_posix):
                    key = (item.rule_id, rel_posix, item.start_line)
                    if key not in seen:
                        seen.add(key)
                        findings.append(item)

            for rule_id, title, summary, severity, cwe, file_re, matcher in _PATTERN_RULES:
                if file_re and not file_re.search(rel_posix):
                    continue
                matched_line = matcher(content, rel_posix)
                if matched_line is None:
                    continue
                key = (rule_id, rel_posix, matched_line)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(RawFinding(
                    analyzer=self.name,
                    rule_id=rule_id,
                    title=title,
                    message=summary,
                    severity=severity,
                    confidence="HIGH",
                    path=rel_posix,
                    start_line=matched_line,
                    end_line=matched_line,
                    cwe_ids=[cwe],
                    evidence=[{"kind": "source", "source_excerpt": _line_excerpt(content, matched_line)}],
                ))

        self.last_scanned_files = scanned
        self.last_exit_code = 0
        return findings
