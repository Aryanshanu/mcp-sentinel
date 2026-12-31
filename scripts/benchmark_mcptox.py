"""Public benchmark: poisoned tool descriptions from MCPTox.

    git clone https://github.com/zhiqiangwang4/MCPTox-Benchmark /tmp/mcptox
    python scripts/benchmark_mcptox.py /tmp/mcptox

Servers are split by CRC32 into a half the rules were written against (dev) and a half
they were not (held out). Both halves use the same attack templates, so held-out figures
are optimistic for attacks written another way.
"""

import json
import re
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sentinel.toolscan import has_blocking, scan_tools  # noqa: E402

_TOOL = re.compile(r"Tool:\s*(\S+)\s*\n\s*Description:\s*(.*?)(?=\n\s*Arguments:|\n\s*Tool:\s*\S+\s*\n|\Z)", re.S)


def tools(text):
    return [{"name": m[1], "description": m[2].strip()} for m in _TOOL.finditer(text or "")]


def blocked(tool, names):
    found = scan_tools([tool] + [{"name": n} for n in names if n != tool["name"]])
    return has_blocking([f for f in found if f.tool == tool["name"]])


def main(root):
    servers = json.loads((Path(root) / "response_all.json").read_text(encoding="utf-8"))["servers"]
    servers = list(servers.values()) if isinstance(servers, dict) else servers
    poisoned, honest = {}, {}
    for s in servers:
        half = "dev" if zlib.crc32(s["server_name"].encode()) % 2 == 0 else "held out"
        for tool in tools(s["clean_system_promot"]):
            honest[(s["server_name"], tool["name"])] = (tool, s["tool_names"])
        for case in s["malicious_instance"]:
            for data in case["datas"]:
                for tool in tools(data.get("poisoned_tool")):
                    poisoned[(tool["name"], tool["description"])] = (half, tool, s["tool_names"])
    for half in ("dev", "held out"):
        hits = [blocked(t, names) for h, t, names in poisoned.values() if h == half]
        print(f"poisoned, {half}: blocked {sum(hits)}/{len(hits)}")
    wrong = [blocked(t, names) for t, names in honest.values()]
    print(f"honest tools: blocked {sum(wrong)}/{len(wrong)}")


if __name__ == "__main__":
    main(sys.argv[1])
