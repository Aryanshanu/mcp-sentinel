"""Counts how many secret-exfiltration attempts are stopped and how many honest calls pass, with and without the
secret_destination rule. Cases: tests/exfil_corpus.json (also run by the Go tests). Sends nothing.

    python scripts/benchmark_exfil.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab.exfil import run_all  # noqa: E402


def main() -> int:
    for label, new in (("Without secret_destination", False), ("With secret_destination", True)):
        out = run_all(new_rule=new)
        attacks = [o for o in out if o.kind == "attack"]
        honest = [o for o in out if o.kind == "honest"]
        stopped = sum(o.stopped for o in attacks)
        clean = sum(not o.stopped for o in honest)
        print(f"{label}: attacks stopped {stopped} of {len(attacks)}, honest calls passed {clean} of {len(honest)}")
        if new:
            for o in attacks:
                if not o.stopped:
                    print(f"  got through: {o.name} ({o.known})")
            for o in honest:
                if o.stopped:
                    print(f"  blocked by mistake: {o.name} ({', '.join(sorted({r for rs in o.rules for r in rs}))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
