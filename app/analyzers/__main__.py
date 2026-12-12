"""Run read-only project profiling and configured static analyzers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.analyzers.orchestrator import AnalyzerOrchestrator
from app.core.findings.benchmark import evaluate_against_benchmark
from app.core.profiler.project_profiler import profile_project


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan", nargs="?", default="scan", choices=["scan"])
    parser.add_argument("path", nargs="?", default=".", help="Project directory to inspect")
    parser.add_argument("--project-id", default="local")
    parser.add_argument("--job-id", default="local")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument(
        "--benchmark",
        type=Path,
        default=None,
        help="Optional benchmark manifest YAML path to compute detection recall.",
    )
    args = parser.parse_args()
    root = Path(args.path).resolve()
    profile = profile_project(root)
    report = AnalyzerOrchestrator().scan(
        root,
        profile,
        project_id=args.project_id,
        job_id=args.job_id,
        timeout_seconds=args.timeout,
    )
    payload = report.to_dict()
    if args.benchmark is not None:
        payload["benchmark"] = evaluate_against_benchmark(
            report.findings,
            args.benchmark.resolve(),
            lab_root_name=root.name,
        )
    print(json.dumps(payload, indent=2))
    return 0 if any(run.status == "COMPLETED" for run in report.analyzer_runs) else 2


if __name__ == "__main__":
    raise SystemExit(main())
