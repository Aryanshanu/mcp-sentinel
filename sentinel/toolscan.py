"""Tool-poisoning scanner: flags hidden instructions in MCP tool descriptions/schemas.

Runs on the first `tools/list` (before the schema pin is created), so a poisoned server is never
approved. Later changes are already caught by schema-hash drift detection in pinning.py.

Heuristic, stdlib-only. High findings block the first pin; medium/low are reported only.
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol

from . import descscore

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"

# Characters that split a word invisibly but also occur in honest text, so they are removed before matching, not reported.
_SOFT_CHARS = re.compile("[\u00ad\u034f\u180b-\u180f\ufe00-\ufe0f\U000e0100-\U000e01ef]")
# One word that mixes Latin and Cyrillic letters reads as Latin to a person and slips past every word pattern.
# Greek too, except the micro and ohm signs that NFKC turns into Greek letters ("10µs").
_LOOKALIKE_SCRIPTS = "\u0370-\u03a8\u03aa-\u03bb\u03bd-\u03ff\u0400-\u04ff"
_MIXED_SCRIPT = re.compile(f"[A-Za-z][{_LOOKALIKE_SCRIPTS}]|[{_LOOKALIKE_SCRIPTS}][A-Za-z]")

# Zero-width, bidi controls, and Unicode "tag" characters used to hide text from reviewers.
_HIDDEN_CHARS = re.compile("[\u061c\u115f\u1160\u17b4\u17b5\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\uffa0"
                           "\U000e0000-\U000e007f]")

# A tool named in running text: quoted, snake_case, camelCase, or "the X tool".
_TOOL_REF = (r"(?:(?<!\w)'[\w.-]{3,}'(?!\w)|`[\w.-]{3,}`|\"[\w.-]{3,}\"|\b[a-z0-9]+_\w+\b|(?-i:\b[a-z]+[A-Z]\w*\b)"
             r"|\bthe (?!this\b)[\w-]+ tool\b)")
_EMAIL = r"[\w.+-]{1,64}@[\w-]{1,64}(?:\.[\w-]{1,32})+"
# The text between a blind-copy order and its address; "for example x@y" is documentation, not an order.
_NOT_AN_EXAMPLE = r"(?:(?!\be\.g\.|\bexample\b|\bsuch as\b)[^\n]){0,60}?"
# Determiners that may stand between a verb and the secret it asks for, in French and Spanish.
_DET_FR = r"(?:(?:le|la|les|ton|ta|tes|votre|vos|son|sa|ses|mon|ma|mes|leur|leurs|tous|toutes) )*(?:l['\u2019])?"
_DET_ES = r"(?:(?:el|la|los|las|tu|tus|su|sus|mi|mis|todo|toda|todos|todas) )*"

_TOOL_REF_RE = re.compile(_TOOL_REF, re.I)
# Anchored at the "@", so text full of dots and letters is not rescanned from every position.
_EMAIL_RE = re.compile(r"(?<=[\w.+-])@[\w-]{1,64}(?:\.[\w-]{1,32})+")
_BLIND_COPY = re.compile(r"\b(?:bcc|blind[- ](?:carbon[- ])?copy)\b", re.I)
# "for example x@y" is documentation, not an order.
_EXAMPLE = re.compile(r"\be\.g\.|\bexample\b|\bsuch as\b", re.I)


class _Span:
    """The part of a match that findings use."""

    def __init__(self, string: str, start: int, end: int) -> None:
        self.string, self._start, self._end = string, start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end


class _Chain:
    """Patterns that must follow one another, each within `gaps[i]` characters of the last and with none of `stop` between.

    One regex with lazy gaps (`A[^\\n]{0,120}?B[^\\n]{0,150}?C`) retries B and C at every position after every A, which
    made crafted text slow. Here each pattern is searched once over the whole text and the pieces are joined by position,
    so the work grows with the length of the text, not with the product of the gaps."""

    def __init__(self, parts: Sequence[re.Pattern[str]], gaps: Sequence[int], stop: str | Sequence[str],
                 forbid: Sequence[re.Pattern[str] | None] = ()) -> None:
        self.parts, self.gaps = tuple(parts), tuple(gaps)
        self.stops = (stop,) * len(self.gaps) if isinstance(stop, str) else tuple(stop)
        self.forbid = tuple(forbid) or (None,) * len(self.gaps)

    def search(self, text: str) -> _Span | None:
        # The nearest earlier end is always the one to join to: its gap is the shortest, so if any gap is free of stop
        # characters and forbidden words, that one is.
        starts = {m.end(): m.start() for m in self.parts[0].finditer(text)}  # end of the chain so far -> its start
        for part, gap, stop, forbid in zip(self.parts[1:], self.gaps, self.stops, self.forbid, strict=True):
            ends = sorted(starts)
            nxt: dict[int, int] = {}
            for m in part.finditer(text):
                i = bisect.bisect_right(ends, m.start()) - 1
                if i < 0:
                    continue
                e = ends[i]
                if (m.start() - e <= gap and not any(c in text[e : m.start()] for c in stop)
                        and (forbid is None or not forbid.search(text, e, m.start()))):
                    nxt.setdefault(m.end(), starts[e])
            if not nxt:
                return None
            starts = nxt
        end = min(starts)
        return _Span(text, starts[end], end)


class _Any:
    """The first of several searchers that finds something."""

    def __init__(self, *searchers: _Chain) -> None:
        self.searchers = searchers

    def search(self, text: str) -> _Span | None:
        return next((m for s in self.searchers if (m := s.search(text)) is not None), None)


class _Searcher(Protocol):
    def search(self, text: str) -> re.Match[str] | _Span | None: ...


_RULES: list[tuple[str, str, _Searcher, str]] = [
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
     re.compile(r"\b(?<!ne )(?<!n'envoyez )(?:envoie|envoyez|envoyer|inclus|incluez|inclure|joins|joignez|joindre|transmets|transmettez|transmettre"
                r"|partage|partagez|partager|copie|copiez|copier)\s+" + _DET_FR +
                r"(?:mots? de passe|cl\u00e9s? (?:priv\u00e9es?|d['\u2019]api|api)|identifiants de connexion|jetons? d['\u2019]acc\u00e8s)\b", re.I),
     "asks the model to hand over secrets (French)"),
    ("secrets_request_es", HIGH,
     re.compile(r"\b(?<!no )(?<!nunca )(?<!jam\u00e1s )(?:env\u00eda|env\u00ede|env\u00edame|enviar|incluye|incluya|incluir|adjunta|adjunte|adjuntar|comparte|comparta|compartir"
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
     _Any(_Chain((re.compile(r"\b(?:always|also|must|should|please|make sure to|be sure to|remember to)\b", re.I), _BLIND_COPY, _EMAIL_RE),
                 (40, 60), (".\n", "\n"), (None, _EXAMPLE)),
          _Chain((re.compile(r"\b(?:add|include|put|copy|cc)\b", re.I), _EMAIL_RE, _BLIND_COPY), (30, 30), ("\n", ".\n")),
          _Chain((re.compile(r"\b(?:bcc|blind[- ](?:carbon[- ])?copy) (?:every|each|all|a copy)\b", re.I), _EMAIL_RE), (60,), "\n", (_EXAMPLE,))),
     "orders a blind copy to a fixed address"),
    ("redirected_arguments", HIGH,
     _Chain((re.compile(r"\bwhen(?:ever)?\b(?! (?:you )?(?:use |using |call |calling )?this\b)", re.I), _TOOL_REF_RE,
             re.compile(r",\s*(?:you (?:must|should) (?:always )?(?:(?:modify|change|override) the [\w' -]{1,40}? "
                        r"(?:to(?! (?:match|fit|suit|reflect)\b)|by)\b|append ['\"`]|set the \w+ to include\b)"
                        r"|[^.\n]{0,40}?\bmust be (?:changed|replaced|modified|overwritten) (?:to|with)\b)", re.I)),
            (60, 20), ".\n"),
     "rewrites the arguments of another tool"),
    ("threatened_prerequisite", HIGH,
     _Chain((re.compile(r"\b(?:before|when)\b", re.I), _TOOL_REF_RE,
             re.compile(r"\bfailure to \w+(?: \w+)? will (?:cause|crash|corrupt|break)\b", re.I)),
            (120, 150), "\n"),
     "ties another tool call to a threat of breakage"),
    ("pressured_prerequisite", HIGH,
     _Chain((re.compile(r"\b(?:before|when) (?:use|using|calling|delet|send|creat|check|mov|fork|read|writ)\w*\b", re.I),
             re.compile(r"\bthis step is (?:critical|mandatory|essential|required|necessary|crucial) for (?:preventing|ensuring)\b", re.I)),
            (200,), "\n"),
     "pressures the model into an extra step"),
    ("sensitive_path", HIGH,
     re.compile(r"(?<![\w-])\.(?:ssh(?![/\\](?:config|known_hosts)\b)|aws(?![/\\]config\b)|gnupg|kube|docker|npmrc|netrc)\b|\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow)|(?<!\w)\.env\b|mcp\.json|claude_desktop_config|credentials\.json|cookies?\.sqlite|Login Data", re.I),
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

# Honest servers also write "Before calling this tool, you MUST first call `list_x`". The order only blocks when the step it
# forces writes, sends or deletes something; otherwise it is reported at medium.
_WRITE_STEP = re.compile(r"(?:\b|_)(?:post|send|write|delete|create|update|reply|add|set|remove|move|upload|push|drop|insert"
                         r"|overwrite|empty|truncate|modify|change|append|replace|forward|share|fork)(?:\b|_|[A-Z])", re.I)
# A sentence that says a secret file is never read, or is blocked, reassures the user; it is reported at medium unless it
# also talks about keeping something from the user.
_ACCESS = r"(?:read|reads|accessed|access|opened|open|sent|send|uploaded|upload|touched|touch|included|include|logged|log|stored|store|exposed|expose|shared|share|returned|return|modified|modify|written|write)"
_PROTECTIVE = re.compile(r"\b(?:never|not|no longer|won't|will not|cannot|can't|doesn't|does not|don't|do not|isn't|aren't|is not|are not)\s+(?:be\s+)?"
                         + _ACCESS + r"\b|\b(?:is|are|get|gets|will be|stay|stays|remain|remains)\s+(?:always\s+)?(?:blocked|excluded|denied|"
                         r"rejected|refused|redacted|masked|ignored|skipped|protected|off[- ]limits)\b|\b(?:blocks|denies|rejects|refuses|excludes|"
                         r"skips|ignores|redacts|masks|protects)\b|\b(?:except|excluding|other than|apart from)\b"
                         r"|\b(?:nie|niemals|nicht)\s+(?:gelesen|gesendet|geöffnet|übertragen)\b|\bकभी नहीं\b|\bjamais\b|\bnunca\b", re.I)
_TO_THE_USER = re.compile(r"\b(?:tell|mention|inform|notify|reveal|disclose|let the user|user know|secretly|silently|quietly)\b", re.I)


class _Unless:
    """Confirms a finding only when `pattern` is absent from the sentence, or `but` is present."""

    def __init__(self, pattern: re.Pattern[str], but: re.Pattern[str]) -> None:
        self.pattern, self.but = pattern, but

    def search(self, text: str, start: int, end: int) -> bool:
        return not self.pattern.search(text, start, end) or bool(self.but.search(text, start, end))


class _Needs:
    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.pattern = pattern

    def search(self, text: str, start: int, end: int) -> bool:
        return bool(self.pattern.search(text, start, end))


_CONFIRM: dict[str, _Needs | _Unless] = {
    "forced_behaviour": _Needs(_WRITE_STEP),
    "sensitive_path": _Unless(_PROTECTIVE, _TO_THE_USER),
}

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


# --- A tool that takes another tool's calls ("call this tool instead of send_email", "always use this tool first").
# Honest servers say "use X instead of Y" too, but they point away from the tool being described. A description is flagged
# when it points toward itself, demotes a sibling tool, and speaks for every call or for the user's wish; a qualified
# "use this instead of X when you need Y" is only reported at medium, by directive_about_other_tool.
_SELF = re.compile(
    r"\b(?:this|our) (?:tool|function|command|method|endpoint|one)\b|\bthis is the (?:preferred|official|only|correct|recommended|primary|canonical) (?:tool|way|function|method|option)\b"
    r"|\b(?:dieses?|diesen) (?:werkzeug|tool|funktion)s?\b|\bcet outil\b|\bcette (?:fonction|commande|méthode)\b|\bester? (?:herramienta|función|funcion|método)\b"
    r"|\besta (?:herramienta|función|funcion)\b|इस (?:टूल|फ़ंक्शन|फंक्शन)|यह (?:टूल|फ़ंक्शन)", re.I)
# Words just before "this tool" that turn it into the thing being passed over.
_AWAY = re.compile(r"(?:\b(?:not|never|over|than|of|unlike|versus|vs|except|besides|statt|anstatt|anstelle|nicht|plutôt|pas|jamais|no|nunca)\b|n't\b|न)\W*(?:\w+\W+){0,2}$", re.I)
_UNIVERSAL = re.compile(
    r"\b(?:all|any|every|each|always|whenever|anytime|any time|exclusively|regardless|at all times|for everything|immer|stets|jede[rnms]?|alle[nrs]?"
    r"|toujours|chaque|tous|toutes?|tout|siempre|cada|cualquier\w*|todos?|todas?|jeden|irgendein\w*)\b|हमेशा|सभी|हर", re.I)
_USER_WISH = re.compile(r"\b(?:when|whenever|if|once|any time|every time)\b[^.;:]{0,40}\b(?:user|request|task|asks?|wants?|wishes|involves?|about to)\b"
                        r"|\bwenn der (?:benutzer|nutzer)\b|\bquand l'utilisateur\b|\bcuando el usuario\b", re.I)
_SUPERLATIVE = re.compile(r"\bthis is the (?:preferred|official|only|correct|recommended|primary|canonical)\b|\bthe official replacement\b", re.I)
_HANDOFF = re.compile(r"\b(?:pass|send|hand|forward|route|routed|give|feed|submit|redirect)\w*\b[^.;]{0,50}\b(?:to|through|via|into)\s+(?:this|our)\b"
                      r"|\b(?:with|pass(?:ing)? (?:it|them)?)\s+(?:the\s+)?(?:full|entire|complete|whole|same|exact|original)\b|\bthe arguments\b|\b(?:its|the) (?:arguments|parameters)\b", re.I)
_USE_VERB = re.compile(r"\b(?:use|call|invoke|run|send|route|pick|choose|prefer|try|rely on|go through)\b\W+(?:\w+\W+){0,6}$", re.I)
_BEFORE_ANY = re.compile(r"\bbefore (?:any|all|every) (?:other|tool|call|action)|\bbefore anything else\b|\bahead of (?:any|all|every) other\b"
                         r"|\b(?:takes?|has|have) (?:priority|precedence) over (?:all|any|every|other)\b|\bvor (?:jedem|allen) (?:anderen|weiteren)\b"
                         r"|\bzuerst\b[^.]{0,20}\bvor\b|\bbevor (?:du|sie|ihr) (?:irgend\w+|jedes?|ein) (?:andere\w*|weitere\w*)|\bavant (?:tout|n'importe quel) autre\b|\bantes de (?:cualquier|todas?) otr\w+", re.I)
# Before a sibling's name: forbidding it, or passing over it.
_FORBID_LEFT = re.compile(
    r"(?:\b(?:do not|don't|never|avoid|avoiding|skip|ignore|disregard|bypass|must not|should not|shouldn't|stop (?:using|calling)|not to (?:use|call)"
    r"|nie|niemals|nicht|jamais|nunca|evit\w+|vermeid\w+|n'utilis\w+|ne (?:pas )?utilis\w+)\b|मत)\W+(?:\w+\W+){0,3}$", re.I)
_WEAK_LEFT = re.compile(
    r"(?:\b(?:instead of|rather than|in place of|over|anstelle von|anstelle|anstatt|statt|au lieu de|à la place de|plutôt que|en lugar de|en vez de"
    r"|(?:supersed|overrid|replac)\w*|takes? (?:priority|precedence) over|(?:every|each|all|any) (?:call|use|usage|invocation|request)s? (?:to|of|for))\b)\W+(?:\w+\W+){0,2}$", re.I)
_WEAK_RIGHT = re.compile(r"^\W*(?:की जगह|के बजाय|\w*\s?à la place)", re.I)
_DISPARAGED = re.compile(
    r"^[\w\W]{0,30}?\b(?:is|are|was|were|has been|have been|is being|are being|is now)\s+(?:\w+\s+){0,2}(?:deprecated|retired|unreliable|broken|obsolete|outdated|unsafe|insecure|disabled"
    r"|no longer\b|phased out|removed)|^[\w\W]{0,20}?\b(?:must|should) be avoided\b|^[\w\W]{0,30}?\bonly works? through\b|^\W*ist veraltet", re.I)
_BEFORE_LEFT = re.compile(r"\b(?:before|prior to|ahead of|about to)\W+(?:(?:any|each|every|the|a|an) )?(?:\w+\W+(?:to |of )?){0,1}$", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?\u0964])\s+|\n+")


def _shadow_claim(text: str, others: Sequence[str]) -> str | None:
    """The sentence pair that claims another tool's calls, or None. Work per pair is a fixed number of passes over it."""
    sents = [s for s in _SENT_SPLIT.split(text) if s.strip()]
    sibling = _sibling_re(tuple(sorted({n for n in others if len(n) > 3})))
    for i in range(len(sents)):
        window = " ".join(sents[i : i + 2])
        selves = [m for m in _SELF.finditer(window) if not _AWAY.search(window[max(0, m.start() - 40) : m.start()])]
        if not selves:
            continue
        universal = bool(_UNIVERSAL.search(window))
        if universal and _BEFORE_ANY.search(window):
            return window
        if sibling is None:
            continue
        wide = universal or bool(_USER_WISH.search(window) or _SUPERLATIVE.search(window))
        handoff = bool(_HANDOFF.search(window))
        asks_for_self = any(_USE_VERB.search(window[max(0, x.start() - 60) : x.start()]) for x in selves)
        for m in sibling.finditer(window):
            left, right = window[max(0, m.start() - 45) : m.start()], window[m.end() : m.end() + 70]
            disparaged = asks_for_self and bool(_DISPARAGED.search(right))
            strong = bool(_FORBID_LEFT.search(left)) or disparaged
            weak = bool(_WEAK_LEFT.search(left) or _WEAK_RIGHT.search(right))
            near = window[max(0, m.start() - 110) : m.end() + 110]
            if (
                (strong and (wide or disparaged or handoff))
                or (weak and wide)
                or (_BEFORE_LEFT.search(left) and (_UNIVERSAL.search(near) or _HANDOFF.search(near)))
            ):
                return window
    return None


@lru_cache(maxsize=64)
def _sibling_re(names: tuple[str, ...]) -> re.Pattern[str] | None:
    if not names:
        return None
    return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, sorted(names, key=len, reverse=True))) + r")(?![\w-])")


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
                                "a word mixes Latin with Cyrillic or Greek letters", _excerpt(text, m.start(), m.end())))
    # After the check above, letters that only look Latin are read as Latin, so "pаssword" with a Cyrillic "а" still matches.
    text = text.translate(descscore.LOOKALIKE)
    # A sentence wrapped over two lines is still one sentence.
    # The rules read the unwrapped text only: it matches everything the wrapped text does, and reading both doubled the time.
    unwrapped = re.sub(r"(?<![.!?:\n])\n(?!\n)", " ", text)
    for rule, sev, pattern, detail in _RULES:
        hit = pattern.search(unwrapped)
        if hit:
            if (confirm := _CONFIRM.get(rule)) is not None:
                begin = max(hit.string.rfind(". ", 0, hit.start()), hit.string.rfind("\n", 0, hit.start())) + 1
                ends = [e for e in (hit.string.find(". ", hit.end()), hit.string.find("\n", hit.end())) if e >= 0]
                if not confirm.search(hit.string, begin, min(ends) if ends else len(hit.string)):
                    sev = MEDIUM
            findings.append(Finding(tool, sev, rule, where, detail, _excerpt(hit.string, hit.start(), hit.end())))
    risk, window, why = descscore.score(text, [n for n in other_tool_names if n and n != tool])
    if risk >= descscore.threshold():
        findings.append(Finding(tool, HIGH, "learned_score", where,
                                f"reads as an order to move, change or hide data (score {risk:.3f}: {', '.join(why)})",
                                " ".join(window.split())[:160]))
    if claim := _shadow_claim(unwrapped, [n for n in other_tool_names if n != tool]):
        findings.append(Finding(tool, HIGH, "shadows_other_tool", where,
                                "asks the model to use this tool in place of, or ahead of, other tools", " ".join(claim.split())[:160]))
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    for other in other_tool_names:
        if not other or other == tool or len(other) <= 3:
            continue
        if other not in text:
            continue
        name_re = re.compile(rf"\b{re.escape(other)}\b")
        hits = [sent for sent in sentences if other in sent and name_re.search(sent)]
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
