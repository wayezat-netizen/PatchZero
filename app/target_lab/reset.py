"""CLI entry point to deterministically reset and seed the PatchZero target lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dotenv import load_dotenv

from app.target_lab.config import LabConfig
from app.target_lab.database import reset_database


def main(argv: list[str] | None = None) -> int:
    load_dotenv(override=False)
    parser = argparse.ArgumentParser(
        description="Reset and re-seed the PatchZero vulnerable Flask/SQLite lab."
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Optional SQLite database path override.",
    )
    parser.add_argument(
        "--no-files",
        action="store_true",
        help="Skip resetting sample files, uploads, and audit log.",
    )
    args = parser.parse_args(argv)

    config = LabConfig.from_env(db_path=args.db_path)
    result = reset_database(config.db_path, reset_files=not args.no_files)
    print(json.dumps({"status": "reset_complete", **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
