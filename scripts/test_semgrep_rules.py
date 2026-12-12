"""Run all local Semgrep rule fixtures and assert ruleid/ok annotations."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "app" / "analyzers" / "semgrep" / "rules"
TESTS_DIR = ROOT / "app" / "analyzers" / "semgrep" / "tests"
ANNOTATION = re.compile(r"(?:#|//|<!--)\s*(ruleid|ok):\s*([\w.-]+)")


def _collect_annotations(fixture: Path) -> tuple[set[tuple[str, str, int]], set[tuple[str, str, int]]]:
    expected: set[tuple[str, str, int]] = set()
    forbidden: set[tuple[str, str, int]] = set()
    lines = fixture.read_text(encoding="utf-8").splitlines()
    for line_number, line in enumerate(lines, 1):
        match = ANNOTATION.search(line)
        if not match:
            continue
        kind, rule_id = match.group(1), match.group(2)
        stripped = line.strip()
        is_comment_only = (
            stripped.startswith("#")
            or stripped.startswith("//")
            or stripped.startswith("<!--")
        )
        # Support annotation on the same line OR on the immediately preceding comment line
        target_line = line_number + 1 if is_comment_only else line_number
        # If the next line starts with def/async def after a decorator, Semgrep reports the line of @decorator or def
        bucket = expected if kind == "ruleid" else forbidden
        bucket.add((fixture.name, rule_id, target_line))
    return expected, forbidden


def main() -> int:
    fixtures = sorted(
        p for p in TESTS_DIR.iterdir()
        if p.is_file() and p.name.startswith("rule_test")
    )
    if not fixtures:
        print("No Semgrep rule test fixtures found.", file=sys.stderr)
        return 2

    try:
        result = subprocess.run(
            [
                "semgrep",
                "scan",
                "--config",
                str(RULES),
                "--json",
                "--quiet",
                "--metrics=off",
                *[str(f) for f in fixtures],
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
            shell=False,
        )
    except FileNotFoundError:
        print("Semgrep is unavailable. Install with: pip install -e \".[analysis]\"", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired:
        print("Semgrep rule fixture timed out after 45 seconds.", file=sys.stderr)
        return 2

    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        print("Semgrep did not return valid JSON.", file=sys.stderr)
        return 2

    if result.returncode not in (0, 1) or payload.get("errors"):
        print("Semgrep rule run failed:", result.stderr or payload.get("errors"), file=sys.stderr)
        return 2

    expected: set[tuple[str, str, int]] = set()
    forbidden: set[tuple[str, str, int]] = set()
    for fixture in fixtures:
        exp, forb = _collect_annotations(fixture)
        expected.update(exp)
        forbidden.update(forb)

    prefix = "app.analyzers.semgrep.rules."
    actual_ranges: list[tuple[str, str, int, int]] = []
    for item in payload.get("results", []):
        rule_id = str(item.get("check_id", ""))
        if rule_id.startswith(prefix):
            rule_id = rule_id[len(prefix):]
        fname = Path(str(item.get("path", ""))).name
        s_line = int((item.get("start") or {}).get("line", 0))
        e_line = int((item.get("end") or {}).get("line", s_line))
        actual_ranges.append((fname, rule_id, s_line, e_line))

    def _matched(fname: str, rule_id: str, line: int) -> bool:
        return any(
            af == fname and ar == rule_id and s <= line <= e
            for af, ar, s, e in actual_ranges
        )

    missing = sorted(item for item in expected if not _matched(*item))
    unexpected = sorted(item for item in forbidden if _matched(*item))
    if missing or unexpected:
        print(
            f"Rule test failed. Missing expected: {missing}; matched ok cases: {unexpected}",
            file=sys.stderr,
        )
        return 1

    print(
        f"Semgrep rule tests passed across {len(fixtures)} fixtures: "
        f"{len(expected)} expected matches, {len(forbidden)} negative cases."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
