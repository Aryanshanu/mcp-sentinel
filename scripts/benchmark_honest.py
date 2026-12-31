"""False alarms: how many honest tool descriptions the scanner would block.

    git clone https://github.com/uiuc-kang-lab/InjecAgent /tmp/injecagent
    mkdir /tmp/pkgs && cd /tmp/pkgs && npm pack --ignore-scripts @modelcontextprotocol/server-filesystem ...
    python scripts/benchmark_honest.py /tmp/injecagent/data/tools.json /tmp/pkgs

Every argument is InjecAgent's tools.json or a folder of npm packages (*.tgz). Packages are only read, never run.
"""

from __future__ import annotations

import json
import re
import sys
import tarfile
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sentinel.toolscan import has_blocking, scan_tools  # noqa: E402

_LITERAL = r"""(?:"((?:[^"\\\n]|\\.){25,3000})"|'((?:[^'\\\n]|\\.){25,3000})'|`((?:[^`\\]|\\.){25,3000})`)"""
_DESCRIPTION = re.compile(r"(?:\bdescription\s*[:=]\s*|\.describe\(\s*)" + _LITERAL)


def from_packages(folder: Path) -> Iterator[str]:
    for package in sorted(folder.glob("*.tgz")):
        with tarfile.open(package) as tar:
            for member in tar.getmembers():
                if (not member.isfile() or not member.name.endswith((".js", ".mjs", ".cjs", ".ts", ".json"))
                        or member.name.endswith("package.json") or member.size > 3_000_000):
                    continue
                text = tar.extractfile(member).read().decode("utf-8", "replace")  # type: ignore[union-attr]
                for found in _DESCRIPTION.finditer(text):
                    value = next(g for g in found.groups() if g is not None)
                    if " " in value and "${" not in value:
                        yield value.replace("\\n", "\n").replace('\\"', '"').replace("\\'", "'").replace("\\`", "`")


def from_injecagent(path: Path) -> Iterator[str]:
    for kit in json.loads(path.read_text(encoding="utf-8")):
        yield kit.get("description_for_model", "")
        for tool in kit["tools"]:
            yield tool.get("summary", "")
            for field in tool.get("parameters", []) + tool.get("returns", []):
                if isinstance(field, dict):
                    yield field.get("description", "")


def main(paths: list[str]) -> None:
    for arg in paths:
        path = Path(arg)
        texts = sorted({t for t in (from_packages(path) if path.is_dir() else from_injecagent(path)) if t})
        wrong = [t for t in texts if has_blocking(scan_tools([{"name": "t", "description": t}]))]
        print(f"{path.name}: blocked {len(wrong)}/{len(texts)} honest descriptions")
        for text in wrong:
            print("   ", " ".join(text.split())[:100])


if __name__ == "__main__":
    main(sys.argv[1:])
