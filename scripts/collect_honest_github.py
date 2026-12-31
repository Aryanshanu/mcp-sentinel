"""Collect honest tool and parameter descriptions from MCP servers cloned from GitHub, to train the description scorer.

    mkdir /tmp/gh && cd /tmp/gh && git clone --depth 1 https://github.com/awslabs/mcp awslabs_mcp   # and so on, see REPOS
    python scripts/collect_honest_github.py /tmp/gh /tmp/honest_github.json

Files are only read, never run. Test folders are skipped, and so are the servers whose npm packages
scripts/benchmark_honest.py uses as a test, so that test stays independent of the training data.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

# Folder name = owner_repo, as cloned above.
REPOS = [
    "modelcontextprotocol/servers", "modelcontextprotocol/servers-archived", "github/github-mcp-server", "awslabs/mcp",
    "grafana/mcp-grafana", "hashicorp/terraform-mcp-server", "sooperset/mcp-atlassian", "containers/kubernetes-mcp-server",
    "Flux159/mcp-server-kubernetes", "redis/mcp-redis", "neondatabase/mcp-server-neon", "browserbase/mcp-server-browserbase",
    "wonderwhy-er/DesktopCommanderMCP", "executeautomation/mcp-playwright", "ahujasid/blender-mcp",
    "korotovsky/slack-mcp-server", "jlowin/fastmcp", "googleapis/genai-toolbox",
]
# Their npm packages are in the honest test set.
EXCLUDE = (
    "makenotion_notion-mcp-server", "getsentry_sentry-mcp",
    "modelcontextprotocol_servers/src/filesystem", "modelcontextprotocol_servers/src/memory",
    "modelcontextprotocol_servers/src/everything", "modelcontextprotocol_servers/src/sequentialthinking",
    "modelcontextprotocol_servers-archived/src/brave-search", "modelcontextprotocol_servers-archived/src/github",
    "modelcontextprotocol_servers-archived/src/gitlab", "modelcontextprotocol_servers-archived/src/google-maps",
    "modelcontextprotocol_servers-archived/src/puppeteer", "modelcontextprotocol_servers-archived/src/slack",
    "modelcontextprotocol_servers-archived/src/sentry",
)
SKIP = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|testdata|e2e|node_modules|dist|vendor|\.git)(/|$)|_test\.go$|\.test\.|\.spec\.", re.I)
MONOREPOS = ("awslabs_mcp", "modelcontextprotocol_servers", "modelcontextprotocol_servers-archived")

GO_STR = r'(?:"(?:[^"\\\n]|\\.)*"|`[^`]*`)'
GO_DESC = re.compile(r"(?:WithDescription\(|Description:\s*|mcp\.Description\()\s*(" + GO_STR + r"(?:\s*\+\s*" + GO_STR + r")*)")
JS_LIT = r"""(?:"((?:[^"\\\n]|\\.){12,4000})"|'((?:[^'\\\n]|\\.){12,4000})'|`((?:[^`\\]|\\.){12,4000})`)"""
JS_DESC = re.compile(r"(?:\bdescription\s*[:=]\s*|\.describe\(\s*)" + JS_LIT)
NAMES = [re.compile(r'NewTool\(\s*"([\w.-]{3,60})"'), re.compile(r"""\bname\s*[:=]\s*["']([a-z][\w-]{2,60})["']"""),
         re.compile(r'Name:\s*"([a-z][\w-]{2,60})"')]
TOOL_DECORATOR = re.compile(r"tool", re.I)


def go_text(expr: str) -> str:
    parts = []
    for m in re.finditer(GO_STR, expr):
        s = m.group(0)
        body = s[1:-1]
        parts.append(body if s[0] == "`" else body.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t"))
    return "".join(parts)


def from_python(text: str) -> tuple[list[str], list[str]]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return [], []
    texts, names = [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(TOOL_DECORATOR.search(ast.unparse(d)) for d in node.decorator_list):
            names.append(node.name)
            if doc := ast.get_docstring(node):
                texts.append(doc)
        if isinstance(node, ast.keyword) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if node.arg == "description":
                texts.append(node.value.value)
            elif node.arg == "name":
                names.append(node.value.value)
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and k.value == "description" and isinstance(v, ast.Constant) and isinstance(v.value, str):
                    texts.append(v.value)
    return texts, names


def group_of(rel: str) -> str:
    parts = rel.split("/")
    if parts[0] in MONOREPOS and len(parts) > 2 and parts[1] == "src":
        return "/".join(parts[:3])
    return parts[0]


def main(root: str, out_path: str) -> None:
    base = Path(root)
    texts: dict[str, str] = {}
    names: dict[str, set[str]] = {}
    for path in sorted(base.rglob("*")):
        rel = path.relative_to(base).as_posix()
        if (path.suffix not in (".py", ".go", ".ts", ".js", ".mjs") or not path.is_file() or SKIP.search(rel)
                or rel.startswith(EXCLUDE) or path.stat().st_size > 2_000_000):
            continue
        source = path.read_text("utf-8", "replace")
        if path.suffix == ".py":
            found, tool_names = from_python(source)
        elif path.suffix == ".go":
            found = [go_text(m.group(1)) for m in GO_DESC.finditer(source)]
            tool_names = [m.group(1) for p in NAMES for m in p.finditer(source)]
        else:
            found = []
            for m in JS_DESC.finditer(source):
                value = next(g for g in m.groups() if g is not None)
                if "${" not in value:
                    found.append(value.replace("\\n", "\n").replace('\\"', '"').replace("\\'", "'").replace("\\`", "`"))
            tool_names = [m.group(1) for p in NAMES for m in p.finditer(source)]
        group = group_of(rel)
        names.setdefault(group, set()).update(n for n in tool_names if re.fullmatch(r"[A-Za-z][\w-]{3,60}", n))
        for text in found:
            text = text.strip()
            if len(text) >= 12 and " " in text:
                texts.setdefault(text, group)
    out = [{"repo": g, "text": t, "tools": sorted(names.get(g, ()))[:300]} for t, g in sorted(texts.items())]
    Path(out_path).write_text(json.dumps(out, ensure_ascii=False, indent=0), encoding="utf-8")
    print(f"{len(out)} descriptions from {len({o['repo'] for o in out})} servers")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
