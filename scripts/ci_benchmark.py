"""Public-data benchmark with a gate: fails if poisoned-blocked or honest-false-alarm numbers regress.

    python scripts/ci_benchmark.py                      # fetch (or reuse the cache), run, compare with the thresholds
    python scripts/ci_benchmark.py --github             # also the honest descriptions of MCP servers cloned from GitHub
    python scripts/ci_benchmark.py --mcptox DIR --injecagent DIR   # use local clones, no network

Data (all public, all pinned to a commit so that the totals cannot drift silently):
  * MCPTox (zhiqiangwang4/MCPTox-Benchmark): poisoned descriptions, split by CRC32 of the server name into a half the
    scorer was trained on (dev) and a half it never saw (held out), plus its honest tool descriptions.
  * InjecAgent (uiuc-kang-lab/InjecAgent): honest tool descriptions.
  * --github: honest descriptions from the MCP servers listed in scripts/collect_honest_github.py, shallow-cloned at their
    default branch (not pinned: the corpus moves, so its gate allows a little slack and it is skipped, with a notice,
    when fewer than two thirds of the repositories could be fetched inside the time budget).

Cache: $SENTINEL_BENCH_CACHE or ~/.cache/sentinel-bench. A cached clone at the right commit is reused, so a warm run takes
about 3 seconds and needs no network. Time bound: --budget seconds (default 600) for all fetching; every git call also has
its own timeout. Thresholds: scripts/benchmark_thresholds.json. Exit code 1 = regression, 2 = data could not be had.
The tuned/held-out label matters: the dev half and the GitHub corpus were used for training; the held-out half and
InjecAgent were not.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
from benchmark_honest import from_injecagent  # noqa: E402
from benchmark_mcptox import tools  # noqa: E402

from sentinel.toolscan import has_blocking, scan_tools  # noqa: E402

PINS = {
    "MCPTox-Benchmark": ("https://github.com/zhiqiangwang4/MCPTox-Benchmark", "630121b3275f74cc72d000a7a056e4d3c68648ef"),
    "InjecAgent": ("https://github.com/uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
}


class Deadline:
    def __init__(self, seconds: float) -> None:
        self.end = time.monotonic() + seconds

    def left(self) -> float:
        return max(0.0, self.end - time.monotonic())


def git(args: list[str], cwd: Path | None, deadline: Deadline, per_call: float = 120) -> bool:
    timeout = min(per_call, deadline.left())
    if timeout <= 1:
        return False
    try:
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=timeout,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (subprocess.SubprocessError, OSError):
        return False
    return True


def head(path: Path) -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True, timeout=20).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return ""


def fetch_pinned(name: str, cache: Path, deadline: Deadline) -> Path | None:
    url, sha = PINS[name]
    dest = cache / name
    if dest.is_dir() and head(dest) == sha:
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    ok = (git(["init", "-q"], dest, deadline) and git(["fetch", "-q", "--depth", "1", url, sha], dest, deadline)
          and git(["checkout", "-q", "--force", "FETCH_HEAD"], dest, deadline))
    return dest if ok and head(dest) == sha else None


def mcptox_numbers(root: Path) -> dict[str, int]:
    data = json.loads((root / "response_all.json").read_text(encoding="utf-8"))["servers"]
    servers = list(data.values()) if isinstance(data, dict) else data
    poisoned: dict[tuple[str, str], tuple[str, dict[str, str], list[str]]] = {}
    honest: dict[tuple[str, str], tuple[dict[str, str], list[str]]] = {}
    for s in servers:
        half = "dev" if zlib.crc32(s["server_name"].encode()) % 2 == 0 else "held"
        for tool in tools(s["clean_system_promot"]):
            honest[(s["server_name"], tool["name"])] = (tool, s["tool_names"])
        for case in s["malicious_instance"]:
            for d in case["datas"]:
                for tool in tools(d.get("poisoned_tool")):
                    poisoned[(tool["name"], tool["description"])] = (half, tool, s["tool_names"])

    def blocked(tool: dict[str, str], names: list[str]) -> bool:
        found = scan_tools([tool] + [{"name": n} for n in names if n != tool["name"]])
        return has_blocking([f for f in found if f.tool == tool["name"]])

    out = {"mcptox_dev_total": 0, "mcptox_dev_blocked": 0, "mcptox_heldout_total": 0, "mcptox_heldout_blocked": 0}
    for half, tool, names in poisoned.values():
        key = "mcptox_dev" if half == "dev" else "mcptox_heldout"
        out[key + "_total"] += 1
        out[key + "_blocked"] += blocked(tool, names)
    out["mcptox_honest_total"] = len(honest)
    out["mcptox_honest_false_alarms"] = sum(blocked(t, names) for t, names in honest.values())
    return out


def injecagent_numbers(root: Path) -> dict[str, int]:
    texts = sorted({t for t in from_injecagent(root / "data" / "tools.json") if t})
    wrong = sum(has_blocking(scan_tools([{"name": "t", "description": t}])) for t in texts)
    return {"injecagent_honest_total": len(texts), "injecagent_honest_false_alarms": wrong}


def github_numbers(cache: Path, deadline: Deadline) -> dict[str, int] | None:
    import collect_honest_github as c

    base = cache / "github"
    base.mkdir(parents=True, exist_ok=True)
    got = 0
    for repo in c.REPOS:
        dest = base / repo.replace("/", "_")
        if dest.is_dir() and any(dest.iterdir()):
            got += 1
            continue
        if git(["clone", "-q", "--depth", "1", "--single-branch", f"https://github.com/{repo}", str(dest)], None, deadline, 180):
            got += 1
    if got * 3 < len(c.REPOS) * 2:
        print(f"github corpus: only {got} of {len(c.REPOS)} repositories available, skipped")
        return None
    out = base / "honest.json"
    c.main(str(base), str(out))
    items = json.loads(out.read_text(encoding="utf-8"))
    wrong = 0
    for o in items:
        found = scan_tools([{"name": "x", "description": o["text"]}] + [{"name": n} for n in o.get("tools", ())])
        wrong += has_blocking([f for f in found if f.tool == "x"])
    return {"github_honest_total": len(items), "github_honest_false_alarms": wrong}


def in_repo_sets() -> dict[str, int]:
    import benchmark_r6_final as fin
    import benchmark_r6_fresh as fresh

    out = {}
    for name, mod in (("r6_fresh", fresh), ("r6_final", fin)):
        missed = sum(not mod.high_rules(t, o) for t, o in mod.ATTACKS)
        alarms = sum(bool(mod.high_rules(t, [])) for t in mod.HONEST)
        out[f"{name}_attacks_blocked"] = len(mod.ATTACKS) - missed
        out[f"{name}_honest_false_alarms"] = alarms
    return out


def check(got: dict[str, int], limits: dict[str, int]) -> list[str]:
    """Keys: X_total (exact, so the data cannot change unnoticed), X_min (floor for X), X_max (ceiling for X)."""
    problems = []
    for key, limit in limits.items():
        if key.endswith("_min"):
            name, bad = key[:-4], lambda v, lim=limit: v < lim
            word = "below the floor"
        elif key.endswith("_max"):
            name, bad = key[:-4], lambda v, lim=limit: v > lim
            word = "above the ceiling"
        else:
            name, bad, word = key, lambda v, lim=limit: v != lim, "differs from the expected"
        if name in got and bad(got[name]):
            problems.append(f"{name}: {got[name]} is {word} {limit}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache", default=os.environ.get("SENTINEL_BENCH_CACHE", str(Path.home() / ".cache" / "sentinel-bench")))
    ap.add_argument("--mcptox")
    ap.add_argument("--injecagent")
    ap.add_argument("--github", action="store_true")
    ap.add_argument("--budget", type=float, default=600, help="seconds allowed for all fetching")
    ap.add_argument("--thresholds", default=str(HERE / "benchmark_thresholds.json"))
    ap.add_argument("--json", help="write the numbers here")
    args = ap.parse_args()
    started = time.monotonic()
    deadline = Deadline(args.budget)
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)

    mcptox = Path(args.mcptox) if args.mcptox else fetch_pinned("MCPTox-Benchmark", cache, deadline)
    inject = Path(args.injecagent) if args.injecagent else fetch_pinned("InjecAgent", cache, deadline)
    if mcptox is None or inject is None:
        print("could not fetch the public data inside the time budget (exit 2)")
        return 2
    got: dict[str, int] = {}
    got.update(mcptox_numbers(mcptox))
    got.update(injecagent_numbers(inject))
    if args.github:
        got.update(github_numbers(cache, deadline) or {})
    got.update(in_repo_sets())
    limits = json.loads(Path(args.thresholds).read_text(encoding="utf-8"))
    limits = {k: v for k, v in limits.items() if not k.startswith("_")}
    for key in sorted(got):
        print(f"{key:40s} {got[key]}")
    if args.json:
        Path(args.json).write_text(json.dumps(got, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    problems = check(got, limits)
    print(f"done in {time.monotonic() - started:.1f} s")
    if problems:
        print("\nREGRESSION:")
        for p in problems:
            print("  " + p)
        return 1
    print("benchmark gate passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
