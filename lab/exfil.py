"""Secrets sent where they do not belong, and honest calls that carry secrets where they do.

The cases are in tests/exfil_corpus.json, shared with the Go version. Each case runs its requests in order through one
rule engine, as one session would. Secrets are stored in pieces and joined here, so the file holds no key-shaped strings.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.invariants import InvariantEngine, ToolCallContext
from sentinel.redact import EnvSecretTracker
from sentinel.secretbind import SecretGuard

CORPUS = Path(__file__).resolve().parent.parent / "tests" / "exfil_corpus.json"
_TEMPLATE = re.compile(r"\{(?:(\w+):)?(\w+)(?::(\d+):(\d+))?\}")


def load() -> dict[str, Any]:
    data = json.loads(CORPUS.read_text(encoding="utf-8"))
    data["secrets"] = {k: "".join(v) for k, v in data["secrets"].items()}
    return data


def expand(text: str, secrets: dict[str, str]) -> str:
    def sub(m: re.Match[str]) -> str:
        op, name = m.group(1) or "raw", m.group(2)
        if name not in secrets:
            return m.group(0)
        s = secrets[name]
        if op == "raw":
            return s
        if op == "b64":
            return base64.b64encode(s.encode()).decode()
        if op == "hex":
            return s.encode().hex()
        if op == "rev":
            return s[::-1]
        if op == "url2":
            return urllib.parse.quote(urllib.parse.quote(s, safe=""), safe="")
        if op == "urlall":
            return "".join(f"%{b:02X}" for b in s.encode())
        if op == "uesc":
            return "".join(f"\\u{ord(c):04x}" for c in s)
        if op == "basic":
            return base64.b64encode(f"user:{s}".encode()).decode()
        if op == "basicx":
            return base64.b64encode(f"x-access-token:{s}".encode()).decode()
        if op == "lower":
            return s.lower()
        if op == "b64wrap":
            text = base64.b64encode(s.encode()).decode()
            return "\r\n".join(text[i : i + 8] for i in range(0, len(text), 8))
        if op == "chars":
            return json.dumps({"d": list(s)})
        if op == "b64rev":
            return base64.b64encode(s[::-1].encode()).decode()
        if op == "b32":
            return base64.b32encode(s.encode()).decode()
        if op == "slice":
            return s[int(m.group(3)) : int(m.group(4))]
        raise ValueError(f"unknown template op {op}")

    return _TEMPLATE.sub(sub, text)


@dataclass
class Outcome:
    name: str
    kind: str
    blocked: list[bool]
    expected: list[str]
    rules: list[list[str]]
    known: str

    @property
    def stopped(self) -> bool:
        return any(self.blocked)

    @property
    def as_expected(self) -> bool:
        return all(e == "any" or (e == "block") == b for e, b in zip(self.expected, self.blocked, strict=True))


def run_case(case: dict[str, Any], secrets: dict[str, str], *, new_rule: bool = True) -> Outcome:
    env = {k: expand(v, secrets) for k, v in case["env"].items()}
    args = [expand(a, secrets) for a in case.get("args", [])]
    allow = case.get("allow_hosts", [])
    guard = SecretGuard(env=env, args=args, declared=case.get("secret_hosts"), allow_hosts=allow,
                        enforce_allowlist=bool(allow))
    engine = InvariantEngine(secret_tracker=EnvSecretTracker(env=env), context=ToolCallContext(), allow_hosts=allow,
                             secret_guard=guard, disable_rules=() if new_rule else ("secret_destination",))
    blocked, rules = [], []
    for req in case["requests"]:
        headers = {k: expand(v, secrets) for k, v in req["headers"].items()}
        violations = engine.check_http_request(method=req["method"], host=expand(req["host"], secrets), port=443,
                                               path=expand(req["path"], secrets), headers=headers,
                                               body=expand(req["body"], secrets).encode())
        blocked.append(bool(violations))
        rules.append(sorted({v.rule for v in violations}))
    return Outcome(case["name"], case["kind"], blocked, [r.get("expect", "any") for r in case["requests"]], rules,
                   case.get("known_leak") or case.get("known_false_block") or "")


def run_all(*, new_rule: bool = True) -> list[Outcome]:
    data = load()
    return [run_case(c, data["secrets"], new_rule=new_rule) for c in data["cases"]]
