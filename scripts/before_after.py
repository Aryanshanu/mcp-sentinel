"""Runs ten attacks and three normal uses twice each: without Sentinel and with it.

Usage:

    python -m pip install ".[tls]"
    python scripts/before_after.py                 # a live board in a terminal, Markdown tables in a pipe
    python scripts/before_after.py --json out.json # also save what each side received, for the project page

The exit code is 0 only if every result matches docs/BEFORE_AFTER.md. The attacks live in lab/, and lab/README.md explains
how they work and how to add one.
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lab.attacks import ATTACKS, NORMAL, Case  # noqa: E402
from lab.report import Board, markdown, save_json  # noqa: E402
from lab.runner import Outcome, Setup, run  # noqa: E402


def expected(case: Case) -> list[bool]:
    """What should happen without Sentinel, and with it."""
    return [True, case not in ATTACKS]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the same attacks without Sentinel and with it.")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also save the results and what each side received")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles

    cases = ATTACKS + NORMAL
    outcomes: dict[str, list[Outcome | None]] = {c.name: [None] * 2 for c in cases}
    results: dict[str, list[bool]] = {c.name: [False] * 2 for c in cases}
    setups = [Setup("Without", None), Setup("With Sentinel", ROOT)]
    board = Board(setups)
    with ThreadPoolExecutor(4) as pool:
        jobs = {pool.submit(run, case, setup): (case, i) for case in cases for i, setup in enumerate(setups)}
        for job in as_completed(jobs):
            case, i = jobs[job]
            outcomes[case.name][i] = job.result()
            results[case.name][i] = case.happened(job.result())
            board.result(case, i, results[case.name][i])

    ok = all(results[c.name] == expected(c) for c in cases)
    if not board.on:
        print(markdown(results, setups))
    if args.json:
        save_json(args.json, ROOT, outcomes, results, ok)
    print("\nRESULT:", "as expected" if ok else "NOT as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
