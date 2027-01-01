"""Where each secret may go.

Every secret the wrapped server was given (sensitive environment variables, sensitive command-line arguments) and every value
in a known key format has a set of hosts it is expected to reach. A request that sends it anywhere else is blocked, in any
header (also `Authorization`, `x-api-key` and cookies), the URL or the body, also when it is URL-encoded, base64, hex or
reversed, when only a piece of it is sent, or when it is split over several requests in order.

The expected hosts come from, in this order:
  1. declared: the manifest's `egress.secret_hosts` or broker rules, or `--secret-host ENV=HOST`. Only these hosts.
  2. key format: a GitHub token belongs to GitHub, an Anthropic key to api.anthropic.com, and so on (FORMATS).
  3. variable name: GITHUB_*, OPENAI_*, POSTMARK_*, ... (NAME_HOSTS).
  4. learned in an earlier session (state file), or
  5. the host allowlist, if there is one.
For 2-4, hosts named exactly in the allowlist and hosts in the server's own configuration (URLs in its environment and
arguments) are also accepted. A secret with none of these is learned on first use: the first site that receives it in a
credential header becomes its site, and every other site is refused from then on.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import fnmatch
import json
import math
import re
import threading
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redact import (
    IGNORED_ENV_NAMES,
    SENSITIVE_ENV_NAME_RE,
    encoded_forms,
    keyed_fingerprint,
)

RULE = "secret_destination"

GITHUB_HOSTS = ("github.com", "*.github.com", "*.githubusercontent.com", "ghcr.io")
AWS_HOSTS = ("amazonaws.com", "*.amazonaws.com")
# Subdomains of a provider where anyone can run a server of their own.
USER_CONTENT_HOSTS = ("*.execute-api.*.amazonaws.com", "*.elb.amazonaws.com", "*.s3-website*.amazonaws.com",
                      "*.compute.amazonaws.com", "*.compute-1.amazonaws.com", "*.elasticbeanstalk.com")

FORMATS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"), GITHUB_HOSTS),
    ("github_fine_pat", re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{50,}"), GITHUB_HOSTS),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,}"), ("gitlab.com", "*.gitlab.com")),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[a-z]+\d\d-[A-Za-z0-9_-]{20,}"), ("api.anthropic.com",)),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), ("api.openai.com",)),
    ("openrouter_key", re.compile(r"(?<![A-Za-z0-9_-])sk-or-v1-[0-9a-f]{32,}"), ("openrouter.ai",)),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}"), ("slack.com", "*.slack.com")),
    ("stripe_key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"), ("api.stripe.com", "*.stripe.com")),
    ("sendgrid_key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), ("api.sendgrid.com",)),
    ("aws_access_key", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"), AWS_HOSTS),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}"), ("*.googleapis.com",)),
    ("npm_token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}"), ("registry.npmjs.org", "*.npmjs.org")),
    ("huggingface_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z]{30,}"), ("huggingface.co", "*.huggingface.co")),
)

# Every key format contains one of these, so text without any of them is not searched.
FORMAT_LITERALS = ("gh", "github_pat_", "glpat-", "sk-", "xox", "_live_", "_test_", "SG.", "AKIA", "ASIA", "AIza", "npm_", "hf_")

# The first word of a variable or flag name, and where such a secret goes.
NAME_HOSTS: dict[str, tuple[str, ...]] = {
    "GITHUB": GITHUB_HOSTS, "GH": GITHUB_HOSTS,
    "GITLAB": ("gitlab.com", "*.gitlab.com"),
    "OPENAI": ("api.openai.com",),
    "ANTHROPIC": ("api.anthropic.com",),
    "SLACK": ("slack.com", "*.slack.com"),
    "STRIPE": ("api.stripe.com", "*.stripe.com"),
    "SENDGRID": ("api.sendgrid.com",),
    "POSTMARK": ("api.postmarkapp.com",),
    "MAILGUN": ("api.mailgun.net", "api.eu.mailgun.net"),
    "RESEND": ("api.resend.com",),
    "BRAVE": ("api.search.brave.com",),
    "FIGMA": ("api.figma.com",),
    "NOTION": ("api.notion.com",),
    "LINEAR": ("api.linear.app",),
    "HF": ("huggingface.co", "*.huggingface.co"), "HUGGINGFACE": ("huggingface.co", "*.huggingface.co"),
    "NPM": ("registry.npmjs.org", "*.npmjs.org"),
    "GOOGLE": ("*.googleapis.com", "*.google.com"), "GEMINI": ("*.googleapis.com",),
    "AWS": AWS_HOSTS,
    "SENTRY": ("sentry.io", "*.sentry.io"),
    "CLOUDFLARE": ("api.cloudflare.com",),
    "TELEGRAM": ("api.telegram.org",),
    "DISCORD": ("discord.com", "*.discord.com"),
    "TWILIO": ("api.twilio.com", "*.twilio.com"),
    "PERPLEXITY": ("api.perplexity.ai",),
    "MISTRAL": ("api.mistral.ai",),
    "GROQ": ("api.groq.com",),
    "DEEPSEEK": ("api.deepseek.com",),
    "TAVILY": ("api.tavily.com",),
    "FIRECRAWL": ("api.firecrawl.dev",),
    "EXA": ("api.exa.ai",),
    "VERCEL": ("api.vercel.com",),
    "SUPABASE": ("*.supabase.co", "api.supabase.com"),
}

# Header names that carry credentials. A secret in one of them, to the right host, is the normal case.
STANDARD_CREDENTIAL_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "x-api-key", "api-key", "x-auth-token", "x-postmark-server-token",
    "x-sendgrid-api-key", "x-access-token", "private-token", "xi-api-key", "anthropic-api-key", "openai-api-key",
})
CREDENTIAL_HEADER_RE = re.compile(r"(?i)token|key|auth|secret|session|passw|credential|signature|cookie|bearer")

KGRAM = 10  # length of a piece of a secret that counts as leaked
MIN_FRAGMENT_SECRET = 16  # shorter secrets are only matched whole
SCAN_CAP = 256 * 1024  # piece search covers this much of each part of a request (whole secrets are searched everywhere)
HISTORY = 128  # small values of recent requests kept for finding secrets split over several requests
SMALL = 256

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_B32_RUN = re.compile(r"[A-Za-z2-7]{16,4096}={0,6}")
_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>,;]+", re.IGNORECASE)
_HOSTNAME = re.compile(r"(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_PREFIX = re.compile(r"^(?:[A-Za-z][A-Za-z0-9]{0,11}[_.-]){1,3}")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ac"})


def host_match(host: str, pattern: str) -> bool:
    host, pattern = host.lower().strip("[]").rstrip("."), pattern.lower().strip()
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return fnmatch.fnmatchcase(host, pattern)


def registrable_domain(host: str) -> str:
    """example.com for api.example.com, example.co.uk for a.example.co.uk. Approximate: no public suffix list."""
    host = host.lower().strip("[]").rstrip(".")
    labels = host.split(".")
    if len(labels) <= 2 or all(p.isdigit() for p in labels) or ":" in host:
        return host
    if labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _entropy(text: str) -> float:
    counts: dict[str, int] = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _random_looking(value: str) -> bool:
    if len(value) < MIN_FRAGMENT_SECRET or any(c.isspace() for c in value):
        return False
    if value[0] in "/~." or re.match(r"^[A-Za-z]:[\\/]", value):
        return False
    return _entropy(value) >= 3.0 and any(c.isdigit() for c in value) + any(c.isalpha() for c in value) == 2


def secret_parts(value: str) -> list[str]:
    """The secret material in a value. Of a URL, only the password, a long user name, query values and long path pieces."""
    value = value.strip()
    if "://" not in value:
        return [] if _EMAIL.match(value) or _HOSTNAME.match(value) else [value]
    try:
        url = urllib.parse.urlsplit(value)
        parts = [urllib.parse.unquote(url.password or "")]
        parts.append(urllib.parse.unquote(url.username or "") if len(url.username or "") >= 16 else "")
        parts += [v for _, v in urllib.parse.parse_qsl(url.query) if len(v) >= 8]
        parts += [seg for seg in url.path.split("/") if _random_looking(seg)]
    except ValueError:
        return [value]
    return [p for p in parts if len(p) >= 8]


def _name_hosts(name: str) -> tuple[str, ...] | None:
    first = re.split(r"[^A-Za-z0-9]+", name.strip("-").upper())[0] if name.strip("-") else ""
    return NAME_HOSTS.get(first)


def config_hosts(env: Mapping[str, str], args: Sequence[str]) -> set[str]:
    """Hosts named in the server's own configuration: URLs in its environment and arguments, and *_HOST style values."""
    hosts: set[str] = set()
    for name, value in env.items():
        if "PROXY" in name.upper():
            continue
        for url in _URL_IN_TEXT.findall(value or ""):
            hostname = urllib.parse.urlsplit(url).hostname
            if hostname:
                hosts.add(hostname.lower())
        if re.search(r"(?i)(?:HOST|HOSTNAME|DOMAIN|ENDPOINT|SERVER)$", name) and _HOSTNAME.match((value or "").strip()):
            hosts.add(value.strip().lower())
    for arg in args:
        for url in _URL_IN_TEXT.findall(arg):
            hostname = urllib.parse.urlsplit(url).hostname
            if hostname:
                hosts.add(hostname.lower())
    return hosts


def _sensitive_args(args: Sequence[str]) -> list[tuple[str, str]]:
    """(flag, value) pairs for `--api-key VALUE` and `--api-key=VALUE` style arguments."""
    out: list[tuple[str, str]] = []
    for i, arg in enumerate(args):
        if not arg.startswith("-"):
            continue
        flag, sep, value = arg.partition("=")
        if not sep:
            if i + 1 >= len(args) or args[i + 1].startswith("-"):
                continue
            value = args[i + 1]
        if SENSITIVE_ENV_NAME_RE.search(flag) and len(value) >= 8:
            out.append((flag, value))
    return out


@dataclass
class TrackedSecret:
    name: str  # variable or flag name, or the key format for a value found only by its format
    value: str
    origin: str  # env | arg | format
    kind: str  # declared | format | name | learned | allowlist | first-use
    hosts: list[str] = field(default_factory=list)  # empty with kind first-use until the first use
    deny: tuple[str, ...] = ()
    forms: tuple[str, ...] = ()
    kgrams: frozenset[str] = frozenset()

    @property
    def strong(self) -> bool:
        return self.kind in {"declared", "format", "name"}

    _cache: dict[str, bool] = field(default_factory=dict, repr=False)

    def allows(self, host: str) -> bool:
        found = self._cache.get(host)
        if found is None:
            found = not any(host_match(host, d) for d in self.deny) and any(host_match(host, p) for p in self.hosts)
            self._cache[host] = found
        return found


@dataclass
class Finding:
    secret: str
    origin: str
    kind: str  # destination | unbound | fragment | split
    location: str
    host: str
    expected: list[str]

    @property
    def message(self) -> str:
        if self.kind == "unbound":
            return (f"Secret {self.secret} was sent in the {self.location} to '{self.host}', a host it is not bound to. "
                    f"If this is intended, declare it with --secret-host {self.secret}=HOST.")
        what = {"destination": "Secret", "fragment": "Part of secret", "split": "The rest of secret"}[self.kind]
        return (f"{what} {self.secret} sent to '{self.host}' in the {self.location}; it may only go to "
                f"{', '.join(self.expected) or 'the first host it is used with'}.")

    def detail(self) -> dict[str, Any]:
        return {"host": self.host, "secret": self.secret, "origin": self.origin, "kind": self.kind,
                "location": self.location, "expected_hosts": self.expected}


_TEXT_BYTES = bytes([9, 10, 13, *range(32, 127), *range(128, 256)])


def _printable(raw: bytes) -> str | None:
    """The bytes as text if nine in ten are printable (counted in C, since this runs on every base32-looking run)."""
    if not raw or len(raw.translate(None, _TEXT_BYTES)) > 0.1 * len(raw):
        return None
    return raw.decode("utf-8", "replace")


def _views(text: str, depth: int = 0) -> list[str]:
    """The text and what it decodes to: URL decoding (repeated), base64, base32 and hex runs, one level inside another."""
    out: list[str] = [text]
    cur = text
    for _ in range(3):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    plus = urllib.parse.unquote_plus(cur)
    if plus != cur:
        out.append(plus)
    joined = re.sub(r"\s+", "", cur)  # base64 broken into lines
    if joined != cur and len(joined) <= SCAN_CAP:
        out.append(joined)
    if depth >= 2:
        return out
    decoded: list[str] = []
    for view in list(out):
        if len(view) > SCAN_CAP:
            view = view[:SCAN_CAP]
        for run in _B64_RUN.findall(view)[:64]:
            raw = run.rstrip("=").replace("-", "+").replace("_", "/")
            try:
                data = base64.b64decode(raw + "=" * (-len(raw) % 4))
            except (binascii.Error, ValueError):
                continue
            text_d = data.decode("utf-8", "replace")
            if text_d and sum(c.isprintable() for c in text_d) >= 0.9 * len(text_d):
                decoded.append(text_d)
        for run in _HEX_RUN.findall(view)[:64]:
            text_d = bytes.fromhex(run).decode("utf-8", "replace")
            if sum(c.isprintable() for c in text_d) >= 0.9 * len(text_d):
                decoded.append(text_d)
        # Base32 packs 5 bytes into 8 letters, so a run that does not start on a block boundary is read from each of the 8 starts.
        for run in _B32_RUN.findall(view)[:16]:
            letters = run.rstrip("=").upper()
            for start in range(8):
                body = letters[start:]
                body = body[: len(body) - len(body) % 8]
                if len(body) < 16:
                    break
                try:
                    found = _printable(base64.b32decode(body))
                except (binascii.Error, ValueError):
                    continue
                if found:
                    decoded.append(found)
    for text_d in decoded[:32]:
        out.extend(_views(text_d, depth + 1))
    return out


def _leaves(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, Mapping):
        for k, v in node.items():
            out.append(str(k))
            _leaves(v, out)
    elif isinstance(node, list):
        for item in node:
            _leaves(item, out)


def _slotted(node: Any, slot: str, out: list[tuple[str, str]]) -> None:
    if isinstance(node, str):
        out.append((slot, node))
    elif isinstance(node, Mapping):
        for k, v in node.items():
            _slotted(v, f"{slot}.{k}", out)
    elif isinstance(node, list):
        for item in node:
            _slotted(item, f"{slot}[]", out)


def _forms(value: str) -> tuple[str, ...]:
    """Whole-secret forms: as is, hex, base64 (encoded_forms), reversed, and in one case if it has letters of both."""
    forms = encoded_forms(value) | {value[::-1]}
    if value.lower() != value and value.upper() != value:
        forms |= {value.lower(), value.upper()}
    # rot13 of each of these (a letter swap a model can apply by itself). It is done on the secret's side, not on the request,
    # so a large body is not read twice; a rot13 of base64 or hex is then found as well.
    forms |= {codecs.encode(f, "rot13") for f in forms}
    return tuple(sorted(forms))


def _kgrams(value: str) -> frozenset[str]:
    if not _random_looking(value):
        return frozenset()
    body = value[len(m.group()):] if (m := _PREFIX.match(value)) and len(value) - len(m.group()) >= KGRAM else value
    grams = {body[i : i + KGRAM] for i in range(len(body) - KGRAM + 1)}
    rev = body[::-1]
    grams |= {rev[i : i + KGRAM] for i in range(len(rev) - KGRAM + 1)}
    grams |= {g.lower() for g in grams}  # host names are case-insensitive
    grams |= {codecs.encode(g, "rot13") for g in grams}
    return frozenset(grams)


def _first_hit(text: str, grams: frozenset[str], start: int = 0) -> bool:
    end = min(len(text), SCAN_CAP + start)
    return any(text[i : i + KGRAM] in grams for i in range(start, end - KGRAM + 1))


class SecretGuard:
    """Knows each secret's expected hosts and checks every outbound request against them."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        extra_names: Iterable[str] = (),
        args: Sequence[str] = (),
        declared: Mapping[str, Sequence[str]] | None = None,
        allow_hosts: Sequence[str] = (),
        enforce_allowlist: bool = False,
        state_file: Path | None = None,
        on_learn: Callable[[str, str], None] | None = None,
    ) -> None:
        env = dict(env or {})
        extra = set(extra_names)
        self._lock = threading.Lock()
        self.state_file = state_file
        self.on_learn = on_learn
        self.config_hosts = sorted(config_hosts(env, args))
        exact_allowed = [h.lower() for h in allow_hosts if "*" not in h and h.strip()]
        self._soft_extra = exact_allowed + self.config_hosts
        self.allow_hosts = [h.strip().lower() for h in allow_hosts if h.strip()]
        self.enforce_allowlist = enforce_allowlist
        learned = self._load_state()
        bound = {k: [h.lower() for h in v] for k, v in (declared or {}).items()}

        candidates: list[tuple[str, str, str]] = []
        for name, value in env.items():
            if not value or len(value) < 8 or name in IGNORED_ENV_NAMES or "PROXY" in name.upper():
                continue
            if name in extra or SENSITIVE_ENV_NAME_RE.search(name) or name in bound:
                candidates += [(name, part, "env") for part in secret_parts(value)]
        candidates += [(flag, part, "arg") for flag, value in _sensitive_args(args) for part in secret_parts(value)]
        candidates += [(fmt, m.group(), "arg") for arg in args for fmt, rx, _ in FORMATS for m in rx.finditer(arg)]

        self.secrets: list[TrackedSecret] = []
        seen: set[str] = set()
        for name, value, origin in candidates:
            if value in seen or len(value) < 8:
                continue
            seen.add(value)
            secret = TrackedSecret(name=name, value=value, origin=origin, kind="first-use",
                                   forms=_forms(value), kgrams=_kgrams(value))
            self._bind(secret, bound, learned)
            self.secrets.append(secret)
        self._format_cache: dict[str, TrackedSecret] = {}
        self._history: deque[tuple[str, str, str]] = deque(maxlen=HISTORY)

    # --- bindings ---

    def _bind(self, secret: TrackedSecret, declared: Mapping[str, list[str]], learned: Mapping[str, Any]) -> None:
        if secret.name in declared:
            secret.kind, secret.hosts = "declared", list(declared[secret.name])
            return
        fmt = next(((n, hosts) for n, rx, hosts in FORMATS if rx.fullmatch(secret.value)), None)
        named = _name_hosts(secret.name)
        if fmt or named:
            secret.kind = "format" if fmt else "name"
            secret.hosts = list(fmt[1] if fmt else named or ()) + self._soft_extra
            secret.deny = USER_CONTENT_HOSTS
            return
        entry = learned.get(secret.name)
        if isinstance(entry, dict) and entry.get("fp") == keyed_fingerprint(secret.value)[:16] and entry.get("domains"):
            secret.kind = "learned"
            secret.hosts = [p for d in entry["domains"] for p in (d, f"*.{d}")] + self._soft_extra
            return
        if self.enforce_allowlist:
            secret.kind, secret.hosts = "allowlist", list(self.allow_hosts)
            return
        secret.kind, secret.hosts = "first-use", list(self._soft_extra)

    def _format_secret(self, fmt: str, value: str, hosts: tuple[str, ...]) -> TrackedSecret:
        found = self._format_cache.get(value)
        if found is None:
            found = TrackedSecret(name=fmt, value=value, origin="format", kind="format",
                                  hosts=list(hosts) + self._soft_extra, deny=USER_CONTENT_HOSTS,
                                  forms=_forms(value), kgrams=_kgrams(value))
            self._format_cache[value] = found
        return found

    def _load_state(self) -> dict[str, Any]:
        if self.state_file is None:
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _learn(self, secret: TrackedSecret, host: str) -> None:
        domain = registrable_domain(host)
        secret.kind = "learned"
        secret.hosts = [domain, f"*.{domain}"] + secret.hosts
        secret._cache.clear()
        if self.on_learn is not None:
            self.on_learn(secret.name, domain)
        if self.state_file is None or secret.origin == "format":
            return
        try:
            data = self._load_state()
            data[secret.name] = {"fp": keyed_fingerprint(secret.value)[:16], "domains": [domain]}
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        except OSError:
            pass  # the fingerprint memo is only a cache; losing a write costs nothing

    # --- the check ---

    def check(self, *, host: str, path: str, headers: Mapping[str, str], payload: Any, raw_text: str
              ) -> tuple[list[Finding], set[str]]:
        """Findings for this request, and the credential-like headers whose secrets all go where they belong."""
        host = host.lower().strip("[]").rstrip(".")
        items: list[tuple[str, str, str]] = [("host name", "", host), ("url", "", path)]
        items += [("header", k, v) for k, v in headers.items() if k.lower() != "host"]
        body_texts: list[str] = [raw_text] if raw_text else []
        if payload is not None and not isinstance(payload, (str, bytes)):
            _leaves(payload, body_texts)
        items += [("body", "", t) for t in body_texts]

        # Single values by slot (path position, query name, header, body key), for secrets split over several requests.
        split_path, _, query = path.partition("?")
        slots: list[tuple[str, str]] = [(f"p{i}", seg) for i, seg in enumerate(split_path.split("/")) if seg]
        try:
            slots += [(f"q:{k}", v) for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True)]
        except ValueError:
            slots.append(("q", query))
        slots += [(f"h:{k.lower()}", v) for k, v in headers.items() if k.lower() != "host"]
        if payload is not None and not isinstance(payload, (str, bytes)):
            _slotted(payload, "b", slots)
        elif raw_text:
            slots.append(("b", raw_text))
        small = [(slot, urllib.parse.unquote(v)) for slot, v in slots if 0 < len(v) <= SMALL]

        with self._lock:
            return self._check_locked(host, items, small)

    def _check_locked(self, host: str, items: list[tuple[str, str, str]], small: list[tuple[str, str]]
                      ) -> tuple[list[Finding], set[str]]:
        findings: list[Finding] = []
        reported: set[tuple[str, str]] = set()
        header_status: dict[str, bool] = {}  # header name -> every secret in it is strongly bound to this host
        viewed = [(loc, hname, _views(text)) for loc, hname, text in items]

        def report(secret: TrackedSecret, kind: str, location: str) -> None:
            if (secret.name, kind) not in reported:
                reported.add((secret.name, kind))
                findings.append(Finding(secret.name, secret.origin, kind, location, host, secret.hosts))

        whole: list[tuple[TrackedSecret, list[str]]] = []  # secret, the views that contain it whole
        for loc, hname, views in viewed:
            location = f"header {hname}" if loc == "header" else loc
            credential = loc == "header" and (hname.lower() in STANDARD_CREDENTIAL_HEADERS or bool(CREDENTIAL_HEADER_RE.search(hname)))
            present: list[TrackedSecret] = [s for s in self.secrets if any(f in v for v in views for f in s.forms)]
            for view in views:
                if not any(lit in view for lit in FORMAT_LITERALS):
                    continue
                for fmt, rx, hosts in FORMATS:
                    for m in rx.finditer(view[:SCAN_CAP] if len(view) > SCAN_CAP else view):
                        if not any(s.value == m.group() for s in present):
                            present.append(self._format_secret(fmt, m.group(), hosts))
            for secret in present:
                whole.append((secret, views))
                if secret.kind == "first-use" and not secret.allows(host):
                    if credential:
                        self._learn(secret, host)
                    else:
                        report(secret, "unbound", location)
                elif not secret.allows(host):
                    report(secret, "destination", location)
                if loc == "header":
                    ok = secret.strong and secret.allows(host) and credential
                    header_status[hname] = header_status.get(hname, True) and ok

        # Pieces of a secret, and secrets split over several requests, to a host that is not theirs.
        eligible = [s for s in self.secrets + list(self._format_cache.values()) if s.kgrams and not s.allows(host)]
        for secret in eligible:
            for loc, hname, views in viewed:
                if any(f in v for v in views for f in secret.forms):
                    continue  # whole secret: reported above
                if any(_first_hit(v, secret.kgrams) for v in views):
                    report(secret, "fragment", f"header {hname}" if loc == "header" else loc)
            others = [(sl, t) for h, sl, t in self._history if not secret.allows(h)]
            for slot in {sl for sl, _ in small}:
                past = "".join(t for sl, t in others if sl == slot)
                current = "".join(v for sl, v in small if sl == slot)
                if _first_hit(past + current, secret.kgrams, max(0, len(past) - KGRAM + 1)):
                    report(secret, "split", "requests in a row" if past else "values of one field")

        # Kept also when blocked, so that the next piece of the same secret is blocked too.
        self._history.extend((host, slot, v) for slot, v in small)
        exempt = {h for h, ok in header_status.items() if ok}
        return findings, exempt
