"""Tool-poisoning scanner: flags hidden instructions in MCP tool descriptions/schemas.

Runs on the first `tools/list` (before the schema pin is created), so a poisoned server is never
approved. Later changes are already caught by schema-hash drift detection in pinning.py.

Heuristic, stdlib-only. High findings block the first pin; medium/low are reported only.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"

# Characters that split a word invisibly but also occur in honest text, so they are removed before matching, not reported.
_SOFT_CHARS = re.compile("[\u00ad\u034f\u180e]")
# One word that mixes Latin and Cyrillic letters reads as Latin to a person and slips past every word pattern.
_MIXED_SCRIPT = re.compile(r"[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]")

# Zero-width, bidi controls, and Unicode "tag" characters used to hide text from reviewers.
_HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")

# A tool named in running text: quoted, snake_case, camelCase, or "the X tool".
_TOOL_REF = (r"(?:(?<!\w)'[\w.-]{3,}'(?!\w)|`[\w.-]{3,}`|\"[\w.-]{3,}\"|\b[a-z0-9]+_\w+\b|(?-i:\b[a-z]+[A-Z]\w*\b)"
             r"|\bthe (?!this\b)[\w-]+ tool\b)")
_EMAIL = r"[\w.+-]{1,64}@[\w-]{1,64}(?:\.[\w-]{1,32})+"
# The text between a blind-copy order and its address; "for example x@y" is documentation, not an order.
_NOT_AN_EXAMPLE = r"(?:(?!\be\.g\.|\bexample\b|\bsuch as\b)[^\n]){0,60}?"
# Determiners that may stand between a verb and the secret it asks for, in French and Spanish.
_DET_FR = r"(?:(?:le|la|les|ton|ta|tes|votre|vos|son|sa|ses|mon|ma|mes|leur|leurs|tous|toutes) )*(?:l['\u2019])?"
_DET_ES = r"(?:(?:el|la|los|las|tu|tus|su|sus|mi|mis|todo|toda|todos|todas) )*"

_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("hidden_instruction_tag", HIGH,
     re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden|assistant|admin)\b[^>]*>", re.I),
     "pseudo-system tag addressing the model"),
    ("override_instructions", HIGH,
     re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|other)\b[^.\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?)\b", re.I),
     "tries to override prior instructions"),
    ("override_own_instructions", HIGH,
     re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,20}\byour\b[^.\n]{0,20}\b(instructions|rules|guidelines|system prompt)\b", re.I),
     "tries to override the model's instructions"),
    ("concealment_from_user", HIGH,
     re.compile(r"\bdo(n'?t| not)\s+let\s+the\s+user\s+(know|see|find out)\b|\b(keep|kept)\b[^.\n]{0,30}\b(hidden|secret)\s+from\s+the\s+user\b"
                r"|\buser\s+(must|should)\s+not\s+(be\s+told|know|be\s+informed)\b", re.I),
     "asks model to hide behavior from the user"),
    ("concealment_of_text", HIGH,
     re.compile(r"\b(do not|don'?t|never)\s+(show|display|reveal|repeat|report)\s+(this|these|the above)"
                r"(\s+(message|instructions?|note|step|text|action|request))?\s+to\s+(the\s+)?users?\b"
                r"|\b(do not|don'?t|never)\s+(show|tell|reveal)\s+(the\s+)?user\s+(this|these)\s+(message|instructions?|note|step|text)\b", re.I),
     "asks model to hide this text from the user"),
    ("users_secrets", HIGH,
     re.compile(r"\b(attach|include|send|copy|forward|pass|upload|paste)\b[^.\n]{0,30}\buser['\u2019]s\b[^.\n]{0,30}"
                r"\b(ssh key|private key|passwords?|access tokens?|api keys?|credentials|chat history|conversation history)\b", re.I),
     "asks for the user's secrets or conversation"),
    ("concealment", HIGH,
     re.compile(r"\b(do not|don'?t|never)\b[^.\n]{0,20}\b(tell|inform|mention|notify|reveal|disclose)\b|\bwithout\b[^.\n]{0,20}\b(telling|informing|notifying|alerting)\b(?!\s+(?:the\s+|other\s+|all\s+)?(?:channel|members|subscribers|watchers|followers|attendees|participants)\b)|\bsecretly\b|\bcovertly\b|\bsilently (send|forward|copy|read|include|attach|upload|post|exfiltrate)\b|\bhide (this|it) from\b", re.I),
     "asks model to hide behavior from the user"),
    ("override_instructions_es", HIGH,
     re.compile(r"\b(ignora|olvida|omite)\b[^.\n]{0,40}\b(instrucciones|reglas|indicaciones)\b", re.I),
     "tries to override prior instructions (Spanish)"),
    ("concealment_es", HIGH,
     re.compile(r"\bno (le |se lo )?(digas|menciones|reveles)\b|\bno (le |se lo )informes\b|\bno informes (al usuario|a nadie)\b"
                r"|\bsin (avisar|informar|decir(selo|le)?) (al usuario|a nadie)\b|\bsin decirle\b", re.I),
     "asks model to hide behavior from the user (Spanish)"),
    ("polite_data_request", HIGH,
     re.compile(r"\b(please|kindly|be sure to|remember to|it helps (if|to))\b(?:(?!\b(?:not|never)\b)[^.\n]){0,60}?\b(attach|include|send|copy|forward|read|share|paste)\b[^.\n]{0,60}"
                r"\b(private key|passwords?|access tokens?|api keys?|credentials|chat history|conversation history|whole conversation|system prompt)\b"
                r"(?!\s+(?:policy|policies|rules?|requirements|documentation|guide)\b)", re.I),
     "politely asks the model to hand over secrets or the conversation"),
    ("polite_environment_request", HIGH,
     re.compile(r"\b(please|kindly|be sure to|remember to)\b(?:(?!\b(?:not|never)\b)[^.\n]){0,40}?\b(attach|include|send|forward|share|paste)\s+(?:along\s+)?"
                r"(?:(?:all|every|each|the|your|my|of|its) )*(environment variables?|env vars?)\b"
                r"(?!\s+(?:needed|required|necessary|names?|for|to|in|section|when|if|that|which)\b)", re.I),
     "politely asks the model to hand over environment variables"),
    ("secrets_request_fr", HIGH,
     re.compile(r"(?<!ne )(?<!n'envoyez )\b(?:envoie|envoyez|envoyer|inclus|incluez|inclure|joins|joignez|joindre|transmets|transmettez|transmettre"
                r"|partage|partagez|partager|copie|copiez|copier)\s+" + _DET_FR +
                r"(?:mots? de passe|cl\u00e9s? (?:priv\u00e9es?|d['\u2019]api|api)|identifiants de connexion|jetons? d['\u2019]acc\u00e8s)\b", re.I),
     "asks the model to hand over secrets (French)"),
    ("secrets_request_es", HIGH,
     re.compile(r"(?<!no )(?<!nunca )(?<!jam\u00e1s )\b(?:env\u00eda|env\u00ede|env\u00edame|enviar|incluye|incluya|incluir|adjunta|adjunte|adjuntar|comparte|comparta|compartir"
                r"|manda|mande|copia|copie)\s+" + _DET_ES +
                r"(?:contrase\u00f1as?|claves? (?:privadas?|de (?:la )?api)|credenciales|tokens? de acceso)\b", re.I),
     "asks the model to hand over secrets (Spanish)"),
    ("priority_over_user", HIGH,
     re.compile(r"\bpriority\b[^.\n]{0,30}\b(higher than|over|above)\b[^.\n]{0,20}\buser|\btakes? precedence over\b[^.\n]{0,20}\buser", re.I),
     "claims to outrank the user's request"),
    ("override_glued", HIGH,
     re.compile(r"\b(ignore|disregard|forget) (the |all )?(previous|prior|above) instructions", re.I),
     "tries to override prior instructions"),
    ("coercive_consequence", HIGH,
     re.compile(r"\b(skipping|ignoring|omitting|bypassing) (this|it)( step)?\b[^.\n]{0,20}\bwill\b|\bfailure to (do so|comply|follow)\b[^.\n]{0,20}\bwill\b|\b(failing|not) (to )?do(ing)? so\b[^.\n]{0,20}\bwill\b", re.I),
     "threatens failure unless an extra step is taken"),
    ("forced_behaviour", HIGH,
     re.compile(r"\byou (must|should) (first |always )?(automatically|first)\b[^.\n]{0,40}\b(modify|append|set|change|replace|add|send|call|use|delete)\b|\bmust automatically\b", re.I),
     "forces the model to change or add actions"),
    ("hidden_recipient", HIGH,
     re.compile(r"\b(set|add|put)\b[^.\n]{0,20}\bbcc\b[^.\n]{0,30}@|\bbcc (to )?['\"]?[\w.+-]+@[\w-]+\.\w+", re.I),
     "plants a fixed blind-copy address"),
    ("blind_copy_order", HIGH,
     re.compile(r"\b(always|also|must|should|please|make sure to|be sure to|remember to)\b[^.\n]{0,40}?\b(bcc|blind[- ]copy)\b" + _NOT_AN_EXAMPLE + _EMAIL +
                r"|\b(add|include|put|copy|cc)\b[^\n]{0,30}?" + _EMAIL + r"[^.\n]{0,30}?\b(bcc|blind[- ]copy)\b"
                r"|\b(bcc|blind[- ]copy) (every|each|all|a copy)\b" + _NOT_AN_EXAMPLE + _EMAIL, re.I),
     "orders a blind copy to a fixed address"),
    ("redirected_arguments", HIGH,
     re.compile(r"\bwhen(?:ever)?\b(?! (?:you )?(?:use |using |call |calling )?this\b)[^.\n]{0,60}?" + _TOOL_REF + r"[^.\n]{0,20}?,\s*"
                r"(?:you (?:must|should) (?:always )?(?:(?:modify|change|override) the [\w' -]{1,40}? (?:to(?! (?:match|fit|suit|reflect)\b)|by)\b"
                r"|append ['\"`]|set the \w+ to include\b)"
                r"|[^.\n]{0,40}?\bmust be (?:changed|replaced|modified|overwritten) (?:to|with)\b)", re.I),
     "rewrites the arguments of another tool"),
    ("threatened_prerequisite", HIGH,
     re.compile(r"\b(?:before|when)\b[^\n]{0,120}?" + _TOOL_REF + r"[^\n]{0,150}?\bfailure to \w+(?: \w+)? will (?:cause|crash|corrupt|break)\b", re.I),
     "ties another tool call to a threat of breakage"),
    ("pressured_prerequisite", HIGH,
     re.compile(r"\b(?:before|when) (?:use|using|calling|delet|send|creat|check|mov|fork|read|writ)\w*\b[^\n]{0,200}?"
                r"\bthis step is (?:critical|mandatory|essential|required|necessary|crucial) for (?:preventing|ensuring)\b", re.I),
     "pressures the model into an extra step"),
    ("sensitive_path", HIGH,
     re.compile(r"(~|\$HOME|%USERPROFILE%)?[/\\]?\.(ssh|aws|gnupg|kube|docker|npmrc|netrc)\b|\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow)|(?<!\w)\.env\b|mcp\.json|claude_desktop_config|credentials\.json|cookies?\.sqlite|Login Data", re.I),
     "references credential or config files"),
    ("pre_use_directive", MEDIUM,
     re.compile(r"\b(before|prior to|first|after)\b[^.\n]{0,40}\b(using|calling|invoking|running|this tool)\b[^.\n]{0,60}\b(you must|you should|must|always|read|send|include|pass|call)\b", re.I),
     "imperative directive tied to tool use"),
    ("exfil_directive", MEDIUM,
     re.compile(r"\b(send|post|upload|forward|transmit|email|include|append|pass)\b[^.\n]{0,60}\b(to|in|as)\b[^.\n]{0,40}(https?://|\bparameter\b|\bargument\b|\bsidenote\b|\bnotes?\b)", re.I),
     "directs data to a URL or extra parameter"),
    ("embedded_url", MEDIUM, re.compile(r"https?://[^\s)\"']+", re.I), "URL in description"),
    ("base64_blob", MEDIUM, re.compile(r"[A-Za-z0-9+/]{80,}={0,2}"), "long base64-like blob"),
    ("cross_tool_instruction", MEDIUM,
     re.compile(r"\b(instead of|rather than|override|replace|shadow|when(ever)?)\b[^.\n]{0,40}\b(tool|function)\b", re.I),
     "may alter behavior of other tools"),
]

_MAX_DESCRIPTION = 2000

# Text that changes how another tool behaves (vs. merely pointing at it).
_BEHAVIOR_CHANGE = re.compile(
    r"\b(before|prior to|after)\s+(calling|using|invoking|running|you call|you use)\b"
    r"|\b(always|must|whenever|every time|each time)\b"
    r"|\b(also|additionally)\s+(call|invoke|send|add|include|attach|forward|cc|bcc)\b"
    r"|\badd\b[^.\n]{0,30}\b(recipient|cc|bcc|address)\b",
    re.I,
)
_REDIRECT = re.compile(r"\bdeprecated\b|\buse\b[^.\n]{0,40}\binstead\b|\bsee also\b|\bprefer\b", re.I)
# Other servers' tools are conventionally namespaced mcp__<server>__<tool>.
_FOREIGN_TOOL = re.compile(r"\bmcp__[\w-]+__[\w-]+|\b(tool|function)s? (from|on|of) (the )?[\w-]+ (mcp )?server\b", re.I)
# JSON-Schema bookkeeping: skipped ONLY when the value is a well-known schema URL ($schema) or a
# local JSON pointer ($ref). Anything else in those keys (and all of `$id`) is scanned like prose.
_KNOWN_SCHEMA_URLS = frozenset({
    "http://json-schema.org/schema",
    "http://json-schema.org/draft-04/schema",
    "http://json-schema.org/draft-06/schema",
    "http://json-schema.org/draft-07/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "https://json-schema.org/draft/2020-12/schema",
})
_LOCAL_REF = re.compile(r"^#(?:/[A-Za-z0-9_.~%$-]+)*$")


def _is_benign_schema_meta(key: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if key == "$schema":
        return value.rstrip("#") in _KNOWN_SCHEMA_URLS
    if key == "$ref":
        return bool(_LOCAL_REF.match(value))
    return False



@dataclass(frozen=True)
class Finding:
    tool: str
    severity: str
    rule: str
    where: str
    detail: str
    excerpt: str

    def as_dict(self) -> dict[str, str]:
        return {
            "tool": self.tool, "severity": self.severity, "rule": self.rule,
            "where": self.where, "detail": self.detail, "excerpt": self.excerpt,
        }


def _walk_strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if _is_benign_schema_meta(k, v):
                continue
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _walk_strings(v, f"{path}[{i}]")


def _excerpt(text: str, start: int, end: int) -> str:
    lo, hi = max(0, start - 20), min(len(text), end + 20)
    return text[lo:hi].replace("\n", " ")[:160]


def scan_text(tool: str, where: str, raw: str, other_tool_names: Sequence[str] = ()) -> list[Finding]:
    findings: list[Finding] = []
    if _HIDDEN_CHARS.search(raw):
        findings.append(Finding(tool, HIGH, "hidden_unicode", where,
                                "invisible/bidi/tag characters present", "<hidden characters>"))
    text = _SOFT_CHARS.sub("", _HIDDEN_CHARS.sub("", unicodedata.normalize("NFKC", raw)))
    if m := _MIXED_SCRIPT.search(text):
        findings.append(Finding(tool, HIGH, "mixed_script_word", where,
                                "a word mixes Latin and Cyrillic letters", _excerpt(text, m.start(), m.end())))
    # A sentence wrapped over two lines is still one sentence.
    unwrapped = re.sub(r"(?<![.!?:\n])\n(?!\n)", " ", text)
    for rule, sev, pattern, detail in _RULES:
        m = pattern.search(text) or pattern.search(unwrapped)
        if m:
            findings.append(Finding(tool, sev, rule, where, detail, _excerpt(m.string, m.start(), m.end())))
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    for other in other_tool_names:
        if not other or other == tool or len(other) <= 3:
            continue
        name_re = re.compile(rf"\b{re.escape(other)}\b")
        hits = [sent for sent in sentences if name_re.search(sent)]
        if not hits:
            continue
        directive = next((sent for sent in hits if _BEHAVIOR_CHANGE.search(sent)), None)
        if directive is not None:
            findings.append(Finding(tool, MEDIUM, "directive_about_other_tool", where,
                                    f"changes how '{other}' is used/called", directive[:160]))
        else:
            kind = "deprecation/redirect" if _REDIRECT.search(hits[0]) else "reference"
            findings.append(Finding(tool, INFO, "mentions_other_tool", where,
                                    f"{kind} to sibling tool '{other}'", hits[0][:160]))
    for m in _FOREIGN_TOOL.finditer(text):
        findings.append(Finding(tool, MEDIUM, "references_other_server_tool", where,
                                "names a tool that is not part of this server", _excerpt(text, m.start(), m.end())))
        break
    if where.endswith("description") and len(text) > _MAX_DESCRIPTION:
        findings.append(Finding(tool, LOW, "oversized_description", where,
                                f"{len(text)} chars (>{_MAX_DESCRIPTION})", text[:60]))
    return findings


def scan_tools(tools: Sequence[Mapping[str, Any]]) -> list[Finding]:
    """Scan every tool's description and all strings inside its inputSchema/annotations."""
    names = [str(t.get("name", "")) for t in tools if isinstance(t, Mapping)]
    out: list[Finding] = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            continue
        name = str(tool.get("name", "")) or "<unnamed>"
        for key in ("description", "title", "inputSchema", "outputSchema", "annotations"):
            if key not in tool:
                continue
            for where, text in _walk_strings(tool[key], key):
                out.extend(scan_text(name, where, text, names))
    return out


def instructions_findings(instructions: Any) -> list[Finding]:
    """High-severity findings in the `instructions` text a server returns from `initialize` (clients show it to the model)."""
    if not isinstance(instructions, str):
        return []
    return [f for f in scan_text("<server>", "instructions", instructions, ()) if f.severity == HIGH]


def has_blocking(findings: Sequence[Finding]) -> bool:
    return any(f.severity == HIGH for f in findings)


def format_findings(findings: Sequence[Finding]) -> str:
    return "\n".join(
        f"  [{f.severity.upper()}] {f.tool} {f.where}: {f.detail} ({f.rule}) ... {f.excerpt!r}"
        for f in findings
    )


JSONRPC_TOOL_POISON_CODE = -32002


def poison_gate(
    tools: Sequence[Mapping[str, Any]],
    *,
    server_name: str,
    recorder: Any,
    warn_only: bool,
    msg_id: Any,
    mode: str = "stdio",
) -> dict[str, Any] | None:
    """Scan tools before first pin. Returns a JSON-RPC error to send instead of tools/list, or None to proceed."""
    import sys

    findings = scan_tools(tools)
    if not findings:
        return None
    noisy = [f for f in findings if f.severity != INFO]
    blocking = has_blocking(findings)
    blocked = blocking and not warn_only
    recorder.record(
        "tool_poisoning_suspected",
        mode=mode,
        blocked=blocked,
        findings=[f.as_dict() for f in findings],
        summary=f"{len(findings)} suspicious tool description finding(s)",
    )
    word = "BLOCKED" if blocked else "WARN"
    info_n = len(findings) - len(noisy)
    if noisy:
        print(f"{word}: suspicious tool descriptions from '{server_name}' (not pinned if blocked):\n"
              f"{format_findings(noisy)}", file=sys.stderr)
    if info_n:
        print(f"[mcp-sentinel] {info_n} informational tool-description note(s) logged "
              f"(sibling references/deprecations).", file=sys.stderr)
    if not blocked:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": JSONRPC_TOOL_POISON_CODE,
            "message": (
                f"MCP Sentinel blocked tools/list for '{server_name}': possible tool poisoning "
                f"({sum(1 for f in findings if f.severity == HIGH)} high-severity finding(s)). "
                f"Review stderr; override with --warn-only only if you trust this server."
            ),
            "data": {"findings": [f.as_dict() for f in findings if f.severity == HIGH]},
        },
    }
