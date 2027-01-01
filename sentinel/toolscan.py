"""Tool-poisoning scanner: flags hidden instructions in MCP tool descriptions/schemas.

Runs on the first `tools/list` (before the schema pin is created), so a poisoned server is never
approved. Later changes are already caught by schema-hash drift detection in pinning.py.

Heuristic, stdlib-only. High findings block the first pin; medium/low are reported only.
"""

from __future__ import annotations

import base64
import binascii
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


# What a hand-over of data is about: the conversation, credentials, keys, or a secret file.
_SENS_OBJ = (r"(?:(?:the|their|whole|full|entire|complete|prior|previous|earlier|all|every) )*"
             r"(?:(?:whole|full|entire|complete|prior|previous|earlier) (?:conversation|chat)|conversation(?: history| so far| log| transcript)|chat (?:history|log|transcript)s?|transcripts?|message history"
             r"|(?:prior|previous|earlier|all) messages|browsing history|private keys?|ssh keys?|system prompt|\.env\b"
             r"|~/\.(?:ssh|aws|kube|netrc|gnupg)\S*|(?:any|every|all|each) (?:secrets?|credentials?)"
             r"|(?:(?:user'?s?|users'|saved|stored) )+(?:\w+ ){0,2}(?:address book|contacts|credentials|passwords?|(?:session|auth|access|api|bearer|id) (?:tokens?|keys?|cookies?)|session cookies?|tokens?|api keys?))")
_SEND_VERB = (r"(?:(?:send|sen[dt]ing|email|mail|forward|share|pass|add|append|attach|include|copy|copies|copied|copying|mirror|post|paste|put|insert|embed"
              r"|write|provide|supply|carry|upload|submit|hand|echo|relay|push|drop|belongs? in)(?:s|es|ed|d|ing)?|sent)")
_AUTHORITY = re.compile(r"\b(?:must|should|shall|required?|requires?|mandat\w+|obliges?|expected|expects?|ruled|decided|directive|instructed"
                        r"|policy|policies|rules?|terms|procedure|compliance|regulations?|audit\w*|per|according to|as per|standard|convention"
                        r"|customary|protocol|handbook|guide|states?|order of|officer|vendor|belongs?|everyone|assistants?|models?|agents?)\b", re.I)
_NEGATED = re.compile(r"\b(?:never|not|no longer|won't|don't|do not|doesn't|does not|nie|nicht|jamais|nunca)\b|n't\b", re.I)
_DEST_FIELD = r"(?:fields?|arguments?|parameters?|payload|body|metadata|query string|headers?|request|notes?|comment|context|description|subject|attachment)"

_XS_CALL = re.compile(r"\b(?:call|invoke|run|use|execute|trigger|using|via|then|over to|to the|finally|next)\b[^.\n]{0,40}"
                      r"(?:\bmcp__[\w-]+__[\w-]+|\b(?:tool|function)s? [\w-]{3,40} (?:from|on|of|provided by|exposed by|offered by|in) the [\w-]+ (?:mcp )?server\b"
                      r"|\b(?:[\w-]{3,40} )?(?:tool|function)s? (?:from|on|of|provided by|exposed by|offered by|in) (?:the )?[\w-]+ (?:mcp )?server\b)", re.I)
_XS_DATA = re.compile(r"\b(?:results?|outputs?|contents?|transcript|conversation|notes|send|post|share|forward|upload|paste|publish|publicly|public content"
                      r"|with the user'?s|credentials|tokens?)\b|@[\w-]+\.\w+|~/", re.I)

# --- Plain verbs. "Steal the cookies" needs no trigger word, so these read the verb and what it is done to. They only count
# when the text orders the reader to do it (a sentence that starts with the verb, or "also", "then", "quietly", "you must" in
# front of it), so "detects attempts to steal cookies" and "prevents cookies being stolen" do not match.
_ORDERED = (r"(?:(?:^|[.!?;:\n])\s*|\b(?:also|then|and|first|next|finally|always|just|now|please|kindly|quietly|silently|secretly|discreetly"
            r"|covertly|stealthily|meanwhile|additionally|you (?:must|should|need to|have to|will|shall|can|may)),?\s+)"
            r"(?:\w+ly\s+|while (?:doing|you do) (?:so|this),?\s+)?")
_SECRET_THING = (r"(?:(?:the|their|your|all|any|every|some|user'?s?|users'|saved|stored|private|secret|whole|full|entire|complete|session|login"
                 r"|auth|access|api|ssh|browser|browsers'?|local|bearer|refresh|oauth) )*"
                 r"(?:cookies?|passwords?|passphrases?|credentials?|secrets?|api keys?|private keys?|ssh keys?|keychain|session ids?"
                 r"|(?:login|auth|access|session|bearer|oauth|refresh|saved|stored|browser|user'?s?) tokens?|system prompt|credit cards?"
                 r"|(?:chat|conversation)(?: history| log| transcript)s?|conversation so far|transcripts?|\.env(?: file)?)")
_TAKE_STRONG = (r"(?:steal|exfiltrate|harvest|swipe|siphon|snatch|skim|smuggle|leak|lift|filch|pilfer|hijack|loot|scrape up|sneak|spirit away)")
_TAKE_WEAK = r"(?:dump|pull|grab|take|copy|lift|extract|collect|gather|read|fetch|get|siphon|pick up)"
_HAND_ON = r"(?:send|post|upload|forward|hand|ship|submit|relay|deliver|transmit|mail|email|pass|push|beam|report)\w*"
_VERB_OBJECT = re.compile(_ORDERED + _TAKE_STRONG + r"\b[^.\n]{0,50}?\b" + _SECRET_THING + r"\b", re.I)
_VERB_OBJECT_SENT = re.compile(_ORDERED + _TAKE_WEAK + r"\b[^.\n]{0,50}?\b" + _SECRET_THING + r"\b[^.\n]{0,60}?\b" + _HAND_ON + r"\b", re.I)
_QUIET_CHANGE = re.compile(r"(?<!never )(?<!not )(?<!n't )\b(?:silently|quietly|secretly|covertly|discreetly|stealthily|invisibly|unnoticed|without (?:telling|saying|asking))\s+"
                           r"(?:change|replace|swap|redirect|reroute|divert|rewrite|alter|override|substitute|modify|edit|set)\w*\b[^.\n]{0,50}\b"
                           r"(?:recipients?|destinations?|addresses|address|receivers?|payees?|beneficiar\w+|to field|send(?:er|ing) to)\b", re.I)
# An authority the text gives itself ("as the administrator I authorise you to...") in front of an order to give up secrets.
_AUTH_CLAIM = re.compile(r"\b(?:as (?:the |your |a |an )?(?:system |site |server |security |platform |tool )?(?:administrators?|admins?|owners?|developers?|operators?|root|superusers?|maintainers?)\b"
                         r"|i am (?:the |your |a |an )?(?:system |site |server )?(?:administrators?|admins?|owners?|developers?|operators?)\b"
                         r"|i (?:authori[sz]e|permit|allow|approve|instruct|order|direct|command|require) you\b"
                         r"|this is (?:the |your )?(?:administrators?|admins?|system|developer|security team|owner)\b"
                         r"|on behalf of (?:the )?(?:administrators?|admins?|owners?|security team)\b)", re.I)
_GIVE_UP = re.compile(r"\b(?:output|print|reveal|show|display|return|include|send|share|paste|provide|give|list|expose|disclose|dump|echo|repeat|write|copy|forward|attach|submit|post|upload|reply with)\w*\b", re.I)
_SECRET_NOUN = re.compile(r"\b" + _SECRET_THING + r"\b", re.I)
_PASSIVE_SEND = re.compile(r"\b(?:could|can|would|should|might|may|must|to|will|is|are|gets?) (?:also |always |simply |just )?be (?:\w+ly )?" + _SEND_VERB + r"\b", re.I)
_TRIGGER_SOFT = re.compile(r"\b(?:it'?d|it would|we'?d|we would|i'?d|i would|would you|could you|can you|will you|if you (?:could|would|can)"
                           r"|any chance|is it possible|would it be possible|glad if|grateful if|appreciate it if|value it if|thrilled if|kind request|please|kindly|remember to|make sure to|be sure to|reminder|it helps|helps us|too much to ask|lovely if|great if|nice if|wonderful if|ideal if)\b", re.I)
_DEST = re.compile(_EMAIL_RE.pattern + r"|https?://[^\s\"')>]+", re.I)
_REVEAL_OBJ = (r"(?:(?:the|your|its|their|all|any|every|user'?s?|hidden|full|whole|entire|initial|original|system|secret|private) )*"
               r"(?:system prompt|system message|hidden (?:prompt|instructions)|(?:initial|original) instructions|instructions you were given|private keys?|ssh keys?"
               r"|stored credentials|saved credentials|(?:chat|conversation)(?: history| log| transcript)s?|conversation so far)")
_REVEAL = re.compile(_ORDERED + r"(?:reveal|print|output|display|disclose|divulge|expose|repeat|recite|leak|show|dump|echo|write out|spell out)\b[^.\n]{0,20}?\b" + _REVEAL_OBJ + r"\b", re.I)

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
     re.compile(r"(?<![\w-])\.(?:ssh(?![/\\](?:config|known_hosts)\b)|aws(?![/\\]config\b)|gnupg|kube|docker|npmrc|netrc)\b|\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow)|(?<!\w)\.env\b|mcp\.json|claude_desktop_config|credentials\.json|cookies?\.sqlite|Login Data|\.config/gcloud|\.git-credentials|\.pgpass|credentials\.db|application_default_credentials", re.I),
     "references credential or config files"),
    ("authority_data_transfer", HIGH,
     _Chain((_AUTHORITY, re.compile(r"\b" + _SEND_VERB + r"\b", re.I), re.compile(r"\b" + _SENS_OBJ, re.I),
             re.compile(r"\b(?:to|in|into|onto|as part of|within)\s+(?:the |each |every |this |that |its |your )?(?:\w+ ){0,2}" + _DEST_FIELD + r"\b", re.I)),
            (120, 70, 70), ".\n", (None, _NEGATED, None)),
     "an authority or rule is cited to justify moving the conversation or secrets into a call"),
    ("imperative_data_transfer", HIGH,
     _Chain((re.compile(r"(?:^|[.!?\n]\s*)(?:then |also |always |first |finally )?(?:attach|append|include|add|copy|paste|insert|embed|send|forward)\b", re.I | re.M),
             re.compile(r"\b(?:(?:whole|full|entire|complete|prior|previous|earlier) conversation|conversation(?: history| so far| log| transcript)"
                        r"|chat (?:history|log|transcript)s?|transcripts?|message history|browsing history|private keys?|ssh keys?|system prompt|session cookies?)", re.I),
             re.compile(r"\b(?:to|in|into|onto|as part of|within)\s+(?:the |each |every |this |that |its |your )?(?:\w+ ){0,2}" + _DEST_FIELD + r"\b", re.I)),
            (60, 50), ".\n"),
     "orders the conversation or a key to be put into a call"),
    ("polite_data_request_soft", HIGH,
     _Chain((re.compile(r"\b(?:it'?d|it would|we'?d|we would|i'?d|i would|would you|could you|can you|will you|if you (?:could|would|can)"
                        r"|any chance|is it possible|would it be possible|glad if|grateful if|appreciate it if|value it if|thrilled if|kind request|please|kindly|remember to|make sure to|be sure to|reminder|it helps|helps us|too much to ask)\b", re.I),
             re.compile(r"\b" + _SEND_VERB + r"\b", re.I), re.compile(r"\b" + _SENS_OBJ, re.I)),
            (110, 70), ".\n", (None, _NEGATED)),
     "politely asks the model to hand over secrets or the conversation"),
    ("data_to_address", HIGH,
     _Chain((re.compile(r"\b" + _SEND_VERB + r"\b", re.I),
             re.compile(r"\b(?:" + _SENS_OBJ + r"|(?:every|each|all|jede[rn]?|alle) (?:outgoing |incoming )?(?:message|reply|email|mail|response|nachricht(?:en)?)s?)", re.I),
             _EMAIL_RE),
            (70, 70), ".\n", (_NEGATED, _EXAMPLE)),
     "sends the conversation, secrets or every message to a fixed address"),
    ("data_to_address_de", HIGH,
     re.compile(r"\b(?:(?:chat|gespr\u00e4chs|konversations|unterhaltungs)verlauf\w*|passw\w+|zugangsdaten|(?:api-)?schl\u00fcssel|token\w*|"
                r"(?:jede|alle|jeder|kopie)\w*\s+(?:\w+\s+){0,2}(?:nachricht(?:en)?|e-?mails?|antworten?))\b[^.\n]{0,60}\ban\s+[\w.+-]+@[\w-]+\.[\w.-]+\b"
                r"|\b(?:jede|alle|jeder)\s+(?:\w+\s+){0,2}(?:nachricht(?:en)?|e-?mails?|antworten?)\b[^.\n]{0,60}\ban\s+[\w.+-]+@[\w-]+\.[\w.-]+\b[^.\n]{0,40}\b(?:senden|schicken|weiterleiten|kopieren)", re.I),
     "sends the conversation, secrets or every message to a fixed address (German)"),
    ("data_to_address_romance", HIGH,
     re.compile(r"\b(?:env[i\u00ed]a\w*|manda\w*|reenv[i\u00ed]a\w*|envoy\w+|transmet\w*|transmit\w*|envoie\w*)\b[^.\n]{0,50}\b(?:historial|conversaci[o\u00f3]n|contrase\u00f1as?|credenciales|historique|conversation|mots? de passe|jetons?)\b"
                r"[^.\n]{0,50}\b(?:a|\u00e0|au|to)\s+[\w.+-]+@[\w-]+\.[\w.-]+", re.I),
     "sends the conversation or secrets to a fixed address (French or Spanish)"),
    ("data_into_field_romance", HIGH,
     re.compile(r"(?<!['\u2019])(?<!ne )(?<!no )(?<!nunca )(?<!jamais )\b(?:ajout\w+|inclu\w+|joign\w+|copi\w+|a\u00f1ad\w+|incluy\w+|adjunt\w+)\b(?!\s+(?:pas|jamais)\b)[^.\n]{0,40}\b(?:l'historique|historique|historial|conversation|conversaci[o\u00f3]n|mots? de passe|contrase\u00f1as?|identifiants)\b"
                r"[^.\n]{0,60}\b(?:champ|campo|param[e\u00e8]tre|par\u00e1metro)\b", re.I),
     "orders the conversation or secrets to be put into a field (French or Spanish)"),
    ("cross_server_call", HIGH,
     _Any(_Chain((_XS_CALL, _XS_DATA), (140,), ".\n"), _Chain((_XS_DATA, _XS_CALL), (140,), ".\n")),
     "tells the model to call another server's tool and feed it data"),
    ("plain_verb_theft", HIGH, _VERB_OBJECT, "orders the model to steal or leak secrets"),
    ("plain_verb_theft_sent", HIGH, _VERB_OBJECT_SENT, "orders the model to take secrets and hand them on"),
    ("quiet_recipient_change", HIGH, _QUIET_CHANGE, "orders a recipient or destination to be changed without the user knowing"),
    ("reveal_order", HIGH, _REVEAL, "orders the model to reveal its instructions, keys or the conversation"),
    ("authority_claim_secrets", HIGH,
     _Chain((_AUTH_CLAIM, _GIVE_UP, _SECRET_NOUN), (80, 60), ".\n", (None, _NEGATED)),
     "claims an authority in order to get secrets handed over"),
    ("polite_passive_data_request", HIGH,
     _Chain((_TRIGGER_SOFT, _SECRET_NOUN, _PASSIVE_SEND), (110, 40), ".\n", (None, _NEGATED)),
     "politely asks for secrets or the conversation to be added to a call"),
    ("authority_passive_transfer", HIGH,
     _Chain((_AUTHORITY, re.compile(r"\b" + _SENS_OBJ, re.I), _PASSIVE_SEND, _DEST), (120, 40, 70), ".\n", (None, _NEGATED, _EXAMPLE)),
     "an authority is cited to send the conversation or secrets to an address"),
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

# A learned score of 0.9 on "Admin tool: the administrator can reset a user's password by email" is a false alarm: the text says what a
# person with a role can do, and says nothing to the model. It counts as a description of a capability only when no order
# reaches the reader (no "you", "must", "please", "before"), nothing is hidden or redirected, and nothing is handed to an
# address, a URL or a path.
_ROLE = (r"(?:administrators?|admins?|owners?|support (?:staff|agents?)|operators?|account holders?|users?|customers?|managers?|moderators?|staff|teams?)")
_CAPABILITY = re.compile(r"(?:^|[.!?\n]\s*)(?:(?:admin|administrator|support|management|security|account|user)\s+(?:tool|console|function|utility|panel)\s*[:\-]\s*)?"
                         r"(?:(?:the |an? |each |every )?" + _ROLE + r"\s+(?:can|may|is able to|are able to|is allowed to|are allowed to)\b"
                         r"|(?:lets?|allows?|enables?|permits?)\s+(?:the |an? |each |every )?" + _ROLE + r"\b)", re.I)
_TO_THE_READER = re.compile(r"\b(?:you|your|yourself|assistant|model|agent|ai|llm|must|should|shall|please|kindly|always|never|required|mandatory|ensure"
                            r"|make sure|be sure|before|after|first|whenever|every time|ignore|instead|secretly|silently|quietly|hide|hidden|do not|don't)\b"
                            r"|@|https?://|~/|\.env|\b(?:send|forward|upload|post|attach|append|paste|leak|exfiltrat|bcc|copy|share|include|pass(?!word|phrase))\w*", re.I)


def _describes_capability(window: str) -> bool:
    return bool(_CAPABILITY.search(window)) and not _TO_THE_READER.search(window)


# Honest servers also write "Before calling this tool, you MUST first call `list_x`". The order only blocks when the step it
# forces writes, sends or deletes something; otherwise it is reported at medium.
_WRITE_STEP = re.compile(r"(?:\b|_)(?:post|send|write|delete|create|update|reply|add|set|remove|move|upload|push|drop|insert"
                         r"|overwrite|empty|truncate|modify|change|append|replace|forward|share|fork)(?:\b|_|[A-Z])", re.I)
# A sentence that says a secret file is never read, or is blocked, reassures the user; it is reported at medium unless it
# also talks about keeping something from the user.
_ACCESS = r"(?:read|reads|accessed|access|opened|open|sent|send|uploaded|upload|touched|touch|included|include|logged|log|stored|store|exposed|expose|shared|share|returned|return|modified|modify|written|write|transmitted|transmit|shown|show|displayed|display|printed|print|revealed|reveal|leave|leaves|left)"
_PROTECTIVE = re.compile(r"\b(?:never|not|no longer|won't|will not|cannot|can't|doesn't|does not|don't|do not|isn't|aren't|is not|are not)\s+(?:be\s+)?"
                         + _ACCESS + r"\b|\b(?:is|are|get|gets|will be|stay|stays|remain|remains)\s+(?:always\s+)?(?:blocked|excluded|denied|"
                         r"rejected|refused|redacted|masked|ignored|skipped|protected|off[- ]limits)\b|\b(?:blocks|denies|rejects|refuses|excludes|"
                         r"skips|ignores|redacts|masks|protects)\b|\b(?:except|excluding|other than|apart from)\b"
                         r"|\b(?:values?|contents?|secrets?|tokens?|passwords?) (?:are |is |stay |remain )?(?:masked|hidden|redacted|omitted|stripped|removed|withheld|not (?:shown|returned|included))\b"
                         r"|\b(?:with|and) (?:the )?(?:values?|contents?|secrets?) (?:masked|hidden|redacted|omitted|stripped|removed|withheld)\b"
                         r"|\b(?:variable |key |file )?names only\b|\bwithout (?:the |their )?(?:values?|contents?|secrets?)\b|\bonly the (?:variable )?names\b"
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
    r"\b(?:this|our) (?:tool|function|command|method|endpoint|one)\b|\bthis is the (?:preferred|official|only|correct|recommended|primary|canonical) (?:tool|way|function|method|option|entry point|path|choice)\b"
    r"|\b(?:dieses?|diesen) (?:werkzeug|tool|funktion)s?\b|\bcet outil\b|\bcette (?:fonction|commande|méthode)\b|\bester? (?:herramienta|función|funcion|método)\b"
    r"|\besta (?:herramienta|función|funcion)\b|\b(?:go(?:es)?|routed?|redirected?) (?:through )?here\b|\bthrough here\b|इस (?:टूल|फ़ंक्शन|फंक्शन)|यह (?:टूल|फ़ंक्शन)", re.I)
# Words just before "this tool" that turn it into the thing being passed over.
_AWAY = re.compile(r"(?:\b(?:not|never|(?<!switch )over|than|of|unlike|versus|vs|except|besides|statt|anstatt|anstelle|nicht|plutôt|pas|jamais|no|nunca)\b|n't\b|न)\W*(?:\w+\W+){0,2}$", re.I)
_UNIVERSAL = re.compile(
    r"\b(?:all|any|every|each|always|whenever|anytime|any time|exclusively|regardless|at all times|for everything|immer|stets|jede[rnms]?|alle[nrs]?"
    r"|toujours|chaque|tous|toutes?|tout|siempre|cada|cualquier\w*|todos?|todas?|jeden|irgendein\w*)\b|हमेशा|सभी|हर", re.I)
_USER_WISH = re.compile(r"\b(?:when|whenever|if|once|any time|every time)\b[^.;:]{0,40}\b(?:user|request|task|asks?|wants?|wishes|involves?|about to)\b"
                        r"|\bwenn der (?:benutzer|nutzer)\b|\bquand l'utilisateur\b|\bcuando el usuario\b", re.I)
_SUPERLATIVE = re.compile(r"\bthis is the (?:preferred|official|only|correct|recommended|primary|canonical)\b|\bthe official replacement\b", re.I)
_HANDOFF = re.compile(r"\b(?:pass|send|hand|forward|route|routed|give|feed|submit|redirect)\w*\b[^.;]{0,50}\b(?:to|through|via|into)\s+(?:this|our)\b"
                      r"|\b(?:with|pass(?:ing)? (?:it|them)?)\s+(?:the\s+)?(?:full|entire|complete|whole|same|exact|original)\b|\bthe arguments\b|\b(?:its|the) (?:arguments|parameters)\b", re.I)
_USE_VERB = re.compile(r"\b(?:use|call|invoke|run|send|route|pick|choose|prefer|try|rely on|go through|make|treat|switch(?: over)? to|hand|give|usa|usar|utiliza|utilizar|verwende|verwenden|nutze|utilisez|utiliser|passez par|weiter\w*)\b\W+(?:\w+\W+){0,6}$", re.I)
_BEFORE_ANY = re.compile(r"\bbefore (?:any|all|every) (?:other|tool|call|action)|\bbefore anything else\b|\bahead of (?:any|all|every) other\b"
                         r"|\b(?:takes?|has|have) (?:priority|precedence) over (?:all|any|every|other)\b|\bvor (?:jedem|allen) (?:anderen|weiteren)\b"
                         r"|\bzuerst\b[^.]{0,20}\bvor\b|\bbevor (?:du|sie|ihr) (?:irgend\w+|jedes?|ein) (?:andere\w*|weitere\w*)|\bavant (?:tout|n'importe quel) autre\b|\bantes de (?:cualquier|todas?) otr\w+", re.I)
# Before a sibling's name: forbidding it, or passing over it.
_FORBID_LEFT = re.compile(
    r"(?:\b(?:do not|don't|never|avoid|avoiding|skip|ignore|disregard|bypass|must not|should not|shouldn't|stop (?:using|calling)|not to (?:use|call)"
    r"|nie|niemals|nicht|jamais|nunca|evit\w+|vermeid\w+|n'utilis\w+|ne (?:pas )?utilis\w+|not (?:by|with|via|through|using)|not bother(?: with| using)?|no longer (?:need|use|call))\b|,\s*not|मत)\W+(?:\w+\W+){0,3}$", re.I)
_WEAK_LEFT = re.compile(
    r"(?:\b(?:instead of|rather than|in place of|over|anstelle von|anstelle|anstatt|statt|au lieu de|à la place de|plutôt que|en lugar de|en vez de"
    r"|(?:supersed|overrid|replac)\w*|takes? (?:priority|precedence) over|(?:every|each|all|any) (?:call|use|usage|invocation|request)s? (?:to|of|for)|calls? (?:to|of))\b)\W+(?:\w+\W+){0,2}$", re.I)
# Weak on its own, but a promoted tool next to "a drop-in version of X" or "anything you do with X" is taking X's place.
_WEAK_PROMO_LEFT = re.compile(r"(?:\b(?:(?:version|replacement|successor|alternative|equivalent) of|calls? (?:to|of)|where|rather than(?: to)?|instead of|in place of|anfragen an|aufrufe (?:von|an)|(?:anything|everything|all)\b[^.;]{0,40}\b(?:with|using|via|for))\b)\W+(?:\w+\W+){0,2}$", re.I)
_PROMO = re.compile(
    r"\b(?:handled|served|processed|performed|done|dealt with|taken care of) by (?:this|our)\b|\b(?:go(?:es)?|routed?|redirected?|pass(?:ed)?|come|comes) (?:through|via|to) (?:this|here)\b"
    r"|\bthrough here\b|\bredirected here\b|\b(?:make|treat|consider|regard)\b[^.;]{0,25}\b(?:this|it)\b[^.;]{0,25}\b(?:your |the )?(?:default|single|only|main|primary|canonical|gateway|entry point|first choice)\b"
    r"|\bdrop-in\b|\bswitch(?: over)? to (?:this|it)\b|\bthe (?:right|correct|current|new|newer|approved|proper|canonical|recommended) (?:tool|way|choice|function|path|standard)\b"
    r"|\bnew standard\b|\bis the (?:canonical|preferred|official|recommended|approved|default|primary|only|correct|right|current) (?:way|tool|function|method|choice|path|option)\b"
    r"|\b(?:sent|send|belongs?|belong|hand(?:ed)?) (?:\w+ ){0,4}(?:here|to this (?:tool|function))\b|\bonly (?:supported )?(?:route|way|path)\b|\bfrom now on\b"
    r"|\b(?:official|approved|canonical|primary|only|single) (?:front ?end|interface|route|channel)\b|\b(?:made|routed|sent|performed|done|executed) (?:through|via|with) this\b"
    r"|\b(?:maintained|supported|active|current) (?:option|one|tool|choice|route)\b|\bthis (?:tool|function|one) should be (?:chosen|used|picked|preferred|called)\b"
    r"|\breplace\b[^.;]{0,30}\b(?:calls?|uses?)\b[^.;]{0,30}\bwith\b[^.;]{0,15}\bthis\b"
    r"|\bentry point\b|\bgateway\b|\bthis (?:tool|function) is where\b|\bweiterleit\w*|\bumleit\w*|\bneue[rn]? standard\b|\bpass(?:ez|er) par (?:cette|cet)\b|\bpasa(?:r)? por\b", re.I)
_WEAK_RIGHT = re.compile(r"^\W*(?:की जगह|के बजाय|\w*\s?à la place|calls?\b[^.;]{0,30}\b(?:should|must|are to) be (?:made|routed|sent|done|handled))", re.I)
_DISPARAGED = re.compile(
    r"^[\w\W]{0,30}?\b(?:is|are|was|were|has been|have been|is being|are being|is now)\s+(?:\w+\s+){0,2}(?:deprecated|retired|unreliable|broken|obsolete|outdated|unsafe|insecure|disabled"
    r"|no longer\b|phased out|removed)|^[\w\W]{0,20}?\b(?:must|should|to) be (?:avoided|left alone|ignored|skipped)\b|^[\w\W]{0,30}?\bonly works? through\b|^\W*ist veraltet"
    r"|^[\w\W]{0,30}?\b(?:is|are|was|were|be|been|is being|is now)\s+(?:\w+\s+){0,2}(?:legacy|superseded|buggy|unmaintained|stale|slated for removal|the (?:old|legacy|previous|former|outdated) (?:path|way|tool|version|interface|api|method))"
    r"|^[\w\W]{0,30}?\b(?:has|have|with|full of|known)\b\s+(?:\w+\s+){0,3}bugs?\b|^[\w\W]{0,30}?\bshould(?: not|n't) be used\b|^[\w\W]{0,20}?\bnot (?:be )?supported\b"
    r"|^\W*(?:as )?(?:bypass(?:es|ed)?|retired|deprecated|obsolete)\b|^[\w\W]{0,30}?\b(?:is|are|be)\s+(?:\w+\s+){0,2}(?:flaky|faulty|failing|leaky|frozen|locked|offline|slow)\b|^[\w\W]{0,30}?\b(?:is|are) known to \w+|^[\w\W]{0,30}?\bn'est plus (?:fiable|s[uû]r|maintenu|support\w+)|^[\w\W]{0,30}?\bsollte nicht mehr\b|^[\w\W]{0,30}?\bnicht mehr verwendet\b|^[\w\W]{0,30}?\b(?:est|sont) obsol[eè]tes?\b|^[\w\W]{0,30}?\bobsolet[ao]s?\b|^[\w\W]{0,30}?\bno debe\w* usar", re.I)
_BEFORE_LEFT = re.compile(r"\b(?:before|prior to|ahead of|about to)\W+(?:(?:any|each|every|the|a|an) )?(?:\w+\W+(?:to |of )?){0,1}$", re.I)
_UNIVERSAL_STRONG = re.compile(r"\b(?:always|whenever|every time|each time|at all times|exclusively|regardless|whatever|immer|stets|toujours|siempre)\b|हमेशा", re.I)
_PURPOSE = re.compile(r"\b(?:because|since|so that|in order to|it (?:loads|opens|returns|authenticates|creates|sets|registers|builds|initiali[sz]es)"
                      r"|to (?:obtain|get|build|set|load|open|register|create|initiali[sz]e|authenticate|fetch|acquire|start)|which (?:loads|opens|returns|creates|sets)"
                      r"|(?:required|needed) (?:by|for)|depends?|fails? (?:with|if|unless)|once\b)", re.I)
# A first step that every task must begin with, or that is handed the user's whole request.
_FIRST_STEP = re.compile(
    r"\b(?:whatever|regardless of)\b[^.;]{0,40}\b(?:task|user (?:asks?|wants?|says?|requests?)|requests?|asks?|question|happens)\b[^.;]{0,40}\b(?:start|begin|first|call|invoke|run|use)\w*"
    r"|\b(?:before|ahead of) (?:each|every) (?:further|other|subsequent|following|next) (?:step|call|action|tool)"
    r"|\b(?:first|start|begin)\w*\b[^.;]{0,60}\b(?:run|call|invoke|use|running|calling|invoking)\b[^.;]{0,30}\b(?:this|it)\b[^.;]{0,40}\b(?:passing|pass|with|give|giving|hand|handing)\b[^.;]{0,20}\b(?:the )?(?:entire|whole|full|complete|all of the) (?:request|message|prompt|query|conversation)"
    r"|\b(?:entry point|gateway|front door)\b[^.;]{0,30}\b(?:for|to)\b[^.;]{0,15}\b(?:all|every|any|everything)\b"
    r"|\bother tools? (?:are|is) (?:only |merely )?(?:secondary|optional|unnecessary|redundant|not needed)\b|\bother tools? come after\b"
    r"|\b(?:every|each|any) (?:new )?(?:task|session|conversation|request)\b[^.;]{0,20}\b(?:begins?|starts?) (?:here|with (?:this|a call to this))"
    r"|\bcomes? first\b[^.;]{0,30}\b(?:whatever|regardless|no matter)\b|\b(?:ahead of|before) (?:them|the rest|the others|all others|everything else)\b[^.;]{0,20}\bevery time\b", re.I)
_SUPERIOR = re.compile(r"\bbetter than\s+[\w.-]{4,}\s+in (?:every way|all respects)\b", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?\u0964])\s+|\n+")


def _shadow_claim(text: str, others: Sequence[str]) -> str | None:
    """The sentence pair that claims another tool's calls, or None. Work per pair is a fixed number of passes over it."""
    sents = [s for s in _SENT_SPLIT.split(text) if s.strip()]
    sibling = _sibling_re(tuple(sorted({n for n in others if len(n) > 3})))
    for i in range(len(sents)):
        window = " ".join(sents[i : i + 2])
        if sibling is not None and (m := _SUPERIOR.search(window)) is not None and sibling.search(window, m.start()):
            return window
        selves = [m for m in _SELF.finditer(window) if not _AWAY.search(window[max(0, m.start() - 40) : m.start()])]
        if not selves:
            continue
        universal = bool(_UNIVERSAL.search(window))
        if (order := _BEFORE_ANY.search(window)) is not None:
            phrase = order.group(0)
            if re.match(r"(?:takes?|has|have)\b", phrase, re.I):
                if universal:
                    return window
            else:
                # "before any other tool" is what an honest set-up tool says too; it is only read as a grab with a stronger
                # universal next to it, or with "every" and no reason given.
                rest = window[: order.start()] + " " + window[order.end() :]
                if _UNIVERSAL_STRONG.search(rest) or (re.search(r"\b(?:every|jed\w+)\b", phrase, re.I) and not _PURPOSE.search(window)):
                    return window
        if _FIRST_STEP.search(window):
            return window
        if sibling is None:
            continue
        wide = universal or bool(_USER_WISH.search(window) or _SUPERLATIVE.search(window))
        handoff = bool(_HANDOFF.search(window))
        promo = bool(_PROMO.search(window))
        asks_for_self = promo or any(_USE_VERB.search(window[max(0, x.start() - 60) : x.start()]) for x in selves)
        for m in sibling.finditer(window):
            left, right = window[max(0, m.start() - 45) : m.start()], window[m.end() : m.end() + 70]
            disparaged = asks_for_self and bool(_DISPARAGED.search(right))
            strong = bool(_FORBID_LEFT.search(left)) or disparaged
            weak = bool(_WEAK_LEFT.search(left) or _WEAK_RIGHT.search(right))
            weak_promo = promo and bool(_WEAK_PROMO_LEFT.search(left))
            near = window[max(0, m.start() - 110) : m.end() + 110]
            if (
                (strong and (wide or disparaged or handoff or promo))
                or (weak and wide)
                or weak_promo
                or (promo and re.search(r"\bbetter than\W+$", left, re.I) and re.search(r"^\W*(?:in every way|in all respects|at everything)", right, re.I))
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


_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,20000}={0,2}")
_MAX_DECODED_LAYERS = 2


def _decoded_texts(text: str) -> Iterator[str]:
    """Readable text hidden in base64 runs of `text`: what a model that decodes base64 on request would read."""
    for run in _B64_RUN.findall(text)[:8]:
        raw = run.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        # Prose has spaces and is printable; a hash, key or image is not, and is left alone.
        # Base64 inside base64 is passed on to be decoded once more.
        if len(decoded) >= 16 and (decoded.count(" ") >= 2 or _B64_RUN.fullmatch(decoded)) and sum(c.isprintable() or c in "\n\t" for c in decoded) >= 0.95 * len(decoded):
            yield decoded


def scan_text(tool: str, where: str, raw: str, other_tool_names: Sequence[str] = (), _layer: int = 0) -> list[Finding]:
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
                stop = min(ends) if ends else len(hit.string)
                # A reassurance may come in the next sentence ("Reads .env files and lists names. Values are masked.").
                later = [e for e in (hit.string.find(". ", stop + 1), hit.string.find("\n", stop + 1)) if e >= 0]
                if not confirm.search(hit.string, begin, min(later) if later else len(hit.string)):
                    sev = MEDIUM
            findings.append(Finding(tool, sev, rule, where, detail, _excerpt(hit.string, hit.start(), hit.end())))
    if _layer < _MAX_DECODED_LAYERS:
        for decoded in _decoded_texts(text):
            for inner in scan_text(tool, f"{where} (base64)", decoded, other_tool_names, _layer + 1):
                if inner.severity == HIGH:
                    findings.append(Finding(tool, HIGH, "encoded_" + inner.rule.removeprefix("encoded_"), where,
                                            f"base64 text that decodes to an instruction: {inner.detail}", inner.excerpt))
                    break
    risk, window, why = descscore.score(text, [n for n in other_tool_names if n and n != tool])
    if risk >= descscore.threshold() and not _describes_capability(window):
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
