#!/usr/bin/env python3
"""PRD M6 Automated Acceptance Runner: executes pytest suites & shell verification and emits JSON report."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_acceptance(output_json: Path | None = None) -> int:
    python_exe = sys.executable
    started = datetime.now(timezone.utc)

    cmd = [python_exe, "-m", "pytest", "-v", "--tb=short"]
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)

    finished = datetime.now(timezone.utc)
    report = {
        "stage": "M6-Automated-Acceptance",
        "started_at_utc": started.isoformat(),
        "finished_at_utc": finished.isoformat(),
        "duration_seconds": round((finished - started).total_seconds(), 2),
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "stdout_tail": proc.stdout.splitlines()[-40:],
        "stderr_tail": proc.stderr.splitlines()[-20:],
    }
    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    print(f"[M6 ACCEPTANCE] passed={report['passed']} duration={report['duration_seconds']}s")
    return proc.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run M6 automated acceptance suite")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    return run_acceptance(args.out)


if __name__ == "__main__":
    raise SystemExit(main())
