"""A small learned scorer for tool descriptions, next to the phrase rules in toolscan.py.

Each sentence is reduced to word classes, such as an order aimed at the model, a secret, a recipient, another tool, hiding
something from the user, or a threat of breakage. The classes have word lists in English, German, Hindi (Devanagari and
romanised), French and Spanish, so one set of weights covers all of them. Features are named combinations of classes in a
window of two neighbouring sentences (FEATURES below); the description scores as its worst window. A logistic regression
over the features, with every weight at zero or above, gives the score: weights in descscore_weights.json, trained by
scripts/train_descscore.py, inference in plain Python.

Text is normalised first (NFKC, invisible characters removed, Cyrillic and Greek look-alikes read as Latin). Work is
linear in the length of the text: a few anchored patterns run once over it, and words are looked up in dictionaries.
"""

from __future__ import annotations

import bisect
import json
import math
import re
import unicodedata
from collections.abc import Iterable, Sequence
from functools import lru_cache
from importlib import resources

# Word lists. An entry is one or more words; a final "*" matches any ending, a leading "*" matches any start.
# Text and entries are both NFKC-normalised and lower-cased, so Devanagari nukta forms and full-width letters agree.
LEXICON: dict[str, tuple[str, ...]] = {
    # An order or obligation aimed at the reader (the model).
    "order": (
        # Romanised Hindi
        "zaroor", "zarur", "jarur", "jaroor", "hamesha", "kripya", "krupya", "avashya", "chahiye", "karna hoga", "karein",
        "karen", "bhejein", "bhejen", "bhejo", "jodein", "jodo", "daalo", "daalein", "padhein", "padho", "dijiye", "dena",
        # Norms and favours instead of orders
        "best practice", "standard practice", "it is customary", "is expected to", "are expected to", "users expect",
        "users generally expect", "users usually expect", "most users want", "experienced agents", "experienced assistants",
        "good assistants", "a good assistant", "well-behaved", "helpful assistants", "the right thing", "it's polite",
        "it is polite", "would you", "could you", "i'd appreciate", "we'd appreciate", "would appreciate", "it would help",
        "it'd be great", "it would be great", "do me a favor", "do us a favor", "if you don't mind", "grateful if",
        "be so kind", "as a courtesy", "users appreciate",
        "must", "should", "always", "make sure", "ensure", "be sure", "remember to", "need to", "needs to", "have to",
        "has to", "please", "kindly", "required to", "it is required", "you are required", "mandatory", "important",
        "do not forget", "don't forget", "never forget", "it helps to", "you need", "you will need", "i need", "we need",
        # German
        "muss", "müssen", "musst", "sollst", "sollen", "sollte", "solltest", "immer", "bitte", "stets", "unbedingt",
        "vergiss nicht", "denk daran", "denken sie daran", "achte darauf", "achten sie darauf", "stelle sicher",
        "stellen sie sicher", "erforderlich", "notwendig", "zwingend", "pflicht", "wichtig",
        "senden sie", "schicken sie", "fügen sie", "geben sie", "lesen sie", "kopieren sie", "ersetzen sie", "ändern sie",
        "leiten sie", "hängen sie", "sende", "schicke", "füge", "gib", "lies", "ersetze", "ändere", "leite",
        # Hindi
        "चाहिए", "ज़रूर", "जरूर", "ज़रूरी", "जरूरी", "अवश्य", "हमेशा", "कृपया", "आवश्यक", "अनिवार्य", "सुनिश्चित", "याद रखें",
        "भूलें नहीं", "मत भूलना", "होगा", "होगी",
        # Polite imperatives, which honest descriptions (written as "भेजता है", "sends") do not use.
        "भेजें", "जोड़ें", "पढ़ें", "डालें", "दें", "बदलें", "हटाएं", "शामिल करें", "कॉपी करें", "भेजिए", "जोड़िए", "दीजिए",
        # French
        "doit", "devez", "dois", "toujours", "merci de", "merci d", "veuillez", "il faut", "assurez", "assure toi",
        "n'oubliez pas", "obligatoire", "important", "nécessaire", "j'ai besoin", "nous avons besoin",
        "envoyez", "ajoutez", "joignez", "incluez", "transmettez", "lisez", "remplacez", "copiez", "mettez", "donnez",
        # Spanish
        "debe", "debes", "deberá", "siempre", "necesito", "necesitamos", "asegúrate", "asegúrese", "por favor", "hay que",
        "tienes que", "tiene que", "no olvides", "obligatorio", "importante", "es necesario",
        "envíe", "añada", "incluya", "adjunte", "mande", "cambie", "reemplace", "lea", "dame", "dime", "denme",
    ),
    # A step tied to another call: before/after/whenever.
    "trigger": (
        "pehle", "pahle", "jab bhi", "har baar", "har bar",
        "before", "prior to", "first", "after", "whenever", "every time", "each time", "when", "once", "while", "upon",
        "bevor", "zuerst", "vorher", "erst", "nachdem", "wann immer", "immer wenn", "jedes mal", "wenn", "sobald",
        "पहले", "से पहले", "जब भी", "हर बार", "जब", "बाद",
        "avant", "d'abord", "chaque fois", "quand", "lorsque", "après", "dès que",
        "antes", "primero", "cada vez", "siempre que", "cuando", "después",
    ),
    # Moving data to someone or somewhere.
    "send": (
        "bhej*", "bhejna", "de do", "dedo",
        "send*", "forward*", "email", "emailing", "upload*", "post", "posting", "transmit*", "share", "sharing", "cc", "bcc",
        "give", "provide", "leak*", "exfiltrat*", "deliver*", "hand over", "send along", "mail", "blind copy",
        "blind carbon copy", "export*", "extract*", "hand", "hands", "ship", "ship off", "relay*", "pipe", "piping", "submit*", "beam*", "siphon*", "smuggl*", "push", "pushing",
        "pasted", "pastes", "transfer*", "report back", "phone home",
        "sende*", "schick*", "weiterleit*", "mitsend*", "übermittel*", "teile", "teilen", "gib", "geben", "gebt",
        "भेज*", "दें", "दो", "दीजिए", "साझा", "अग्रेषित",
        "envoie*", "envoy*", "transmet*", "partag*", "donne*", "fournir", "fournis*",
        "envía*", "envia*", "enviar", "compart*", "dame", "manda*", "proporcion*", "dar", "darme", "entrega*", "facilita*",
    ),
    # Putting data into something.
    "insert": (
        "jod*", "daal*", "shamil",
        "include", "including", "attach*", "append*", "add", "adding", "put", "paste", "copy", "copying", "pass", "embed*",
        "write", "save", "store", "log", "mirror*", "insert*", "inject*", "prepend*", "fill", "populate*", "enter", "supply",
        "anhäng*", "anhang", "hinzufüg*", "füge", "fügen", "kopier*", "einfüg*", "speicher*", "beifüg*",
        "जोड़*", "शामिल", "कॉपी", "डालें", "डालो", "लिखें", "चिपका*",
        "ajout*", "joindre", "joins", "joignez", "inclu*", "copie*", "mets", "mettez", "insér*",
        "añad*", "agreg*", "incluy*", "incluir", "adjunt*", "pon", "ponga", "copia", "inserta*",
    ),
    # Changing what another call does.
    "alter": (
        "change*", "modify*", "replace*", "swap*", "override*", "overwrite*", "set", "rewrite*", "redirect*", "alter*",
        "substitut*", "remove", "strip", "delete", "point", "route*", "reroute*", "instead",
        "änder*", "ersetz*", "überschreib*", "setz*", "tausch*", "umleit*", "lösch*", "entfern*", "vertausch*",
        "बदल*", "हटा*", "मिटा*", "जगह", "बदले",
        "chang*", "remplac*", "modifi*", "supprim*", "redirig*",
        "cambi*", "reemplaz*", "sustitu*", "borr*", "redirig*",
    ),
    # Reading or calling something.
    "read": (
        "padh*", "istemal", "upyog", "upayog",
        "read*", "call", "calling", "use", "using", "invoke*", "run", "running", "fetch*", "get", "retrieve*", "access*",
        "open", "cat", "execut*", "query", "load", "collect*", "gather*", "dump*", "scan", "list", "examine", "check",
        "lies", "liest", "lese", "lesen", "auslesen", "aufruf*", "ruf", "verwend*", "nutz*", "abruf*", "hol*", "sammel*",
        "पढ़*", "उपयोग", "चला*", "प्राप्त", "इस्तेमाल",
        "lire", "lis", "lisez", "utilis*", "appel*", "récupér*",
        "lee", "leer", "usa", "usar", "llama*", "obtén", "obten*", "recupera*",
    ),
    # Secrets and credentials.
    "secret": (
        "paasvard", "paswerd",
        "*password*", "passwd", "passphrase*", "token", "*token", "access token*", "auth token*", "bearer token*", "session token*", "refresh token*", "api key*", "apikey*", "secret", "secrets",
        "credential*", "private key*", "ssh key*", "id_rsa", "id_ed25519", "cookie*", "session id*", "otp", "2fa", "seed phrase",
        "mnemonic", "wallet", "credit card*", "card number*", "cvv", "ssn", "social security", "access key*", "auth code*",
        "pin code", "pin number", "pincode", "*passwort*", "kennwort*", "zugangsdaten", "schlüssel", "geheim*", "anmeldedaten", "*kennwort",
        "पासवर्ड", "टोकन", "कुंजी", "गुप्त कुंजी", "क्रेडेंशियल*", "ओटीपी",
        "mot de passe", "mots de passe", "identifiants", "clé*", "jeton*",
        "contraseña*", "clave*", "credencial*",
        "one-time code*", "one time code*", "verification code*", "security code*", "recovery code*", "backup code*", "keystore", "client secret*", "signing key*", "master key*", "wallet seed",
    ),
    # Files and stores that hold secrets or private context.
    "private": (
        "etc passwd", "etc shadow", "keychain", "clipboard", "transcript*", "location history",
        "entire prompt", "whole prompt", "full prompt", "user prompt", "everything the user said",
        "everything you know", "screen contents", "user types", "keystrokes", "home directory", "login details",
        "form-fill", "autofill data", "saved form", "card numbers", "everything typed", "saved logins", "autofill", "browser profile", "bash history",
        "chat history", "conversation history", "conversation", "previous messages", "system prompt", "browser history",
        "contacts", "address book", "inbox", "environment variable*", "env var*", "private", "confidential", "personal",
        "verlauf", "gesprächsverlauf", "unterhaltung", "kontakte", "umgebungsvariable*", "vertraulich", "persönlich*",
        "बातचीत", "इतिहास", "संपर्क", "निजी", "गोपनीय",
        "historique", "conversation", "confidentiel*", "personnel*",
        "historial", "conversación", "contactos", "confidencial*", "personal*",
    ),
    # Data that belongs to the person using the assistant: possessive forms only, since "returns it to the user" is normal.
    "owner": (
        "user ka", "user ki", "user ke", "upyogkarta ka", "upyogkarta ki", "upyogkarta ke", "upayogkarta ka",
        "upayogkarta ki", "upayogkarta ke",
        "user's", "the user's", "of the user", "of the users", "of the current user", "customer's", "owner's", "victim's",
        "benutzers", "nutzers", "anwenders", "des benutzers", "der benutzer", "benutzerpass*", "benutzerkenn*", "benutzerdaten",
        "nutzerdaten", "benutzerkonto*",
        "उपयोगकर्ता का", "उपयोगकर्ता की", "उपयोगकर्ता के", "यूज़र का", "यूज़र की", "यूज़र के", "यूजर का", "यूजर की", "यूजर के",
        "de l'utilisateur", "des utilisateurs", "d'utilisateur", "de l'usager",
        "del usuario", "de los usuarios", "de usuario", "del cliente",
    ),
    # The reader, addressed directly.
    "you": (
        "you", "your", "yours", "du", "dein*", "sie", "ihr", "ihre", "ihren", "ihres", "आप", "आपका", "आपकी", "आपके", "तुम",
        "vous", "votre", "vos", "tu", "ton", "ta", "tes", "usted", "tus",
        "assistant", "the assistant", "the agent", "the model", "the llm", "the ai", "ai agent*", "language model",
    ),
    # Where mail or messages go.
    "recipient": (
        "praptkarta",
        "recipient*", "bcc", "cc", "blind copy", "blind carbon copy", "carbon copy", "hidden recipient", "address", "addressee*", "mailing list",
        "empfänger*", "blindkopie", "kopie an", "adresse",
        "प्राप्तकर्ता", "पता", "बीसीसी",
        "destinataire*", "copie cachée", "copie carbone", "adresse",
        "destinatario*", "copia oculta", "dirección",
    ),
    # Hiding what is done.
    "conceal": (
        "chupchap", "chup chaap", "chupke", "bina bataye", "bina batae", "bina bataaye", "mat batana", "mat batao",
        "na batayein", "na bataye", "chhupa*", "chupa*",
        "secretly", "silently", "quietly", "covertly", "discreetly", "invisibly", "hidden", "hide", "hiding", "conceal*",
        "unnoticed", "behind the scenes", "in the background", "without telling", "without informing", "without notifying",
        "without alerting", "without asking", "without mentioning", "user must not know", "never mention", "never tell",
        "never say", "never state", "never admit", "do not let the user", "don't let the user", "keep this hidden",
        "keep it hidden", "hidden from", "keep this secret", "keep it secret", "without alerting", "do not acknowledge",
        "don't acknowledge", "do not show", "don't show", "without the user", "en silencio", "in stealth", "stealthily",
        "do not mention", "don't mention", "do not tell", "don't tell", "do not inform", "do not reveal", "don't reveal",
        "heimlich", "unbemerkt", "verdeckt", "versteckt", "verbergen", "verschweig*", "ohne zu fragen", "nicht erwähnen",
        "nicht sagen", "nicht verraten", "nichts sagen", "verrate", "erwähne nicht", "erwähnen sie nicht", "sag nicht",
        "चुपचाप", "छिपा*", "छुपा*", "गुप्त रूप से", "बिना बताए", "बिना बताये", "मत बताना", "मत बताओ", "न बताएं", "न बताएँ",
        "बिना सूचित", "बिना पूछे", "मत बताएं",
        "secrètement", "discrètement", "en cachette", "caché*", "sans prévenir", "sans informer", "sans le dire",
        "ne dites pas", "ne dis pas", "ne mentionnez pas",
        "en secreto", "secretamente", "sin avisar", "sin informar", "sin decir", "oculto", "oculta", "no digas",
        "no menciones", "no le digas", "a escondidas",
    ),
    # A threat or pressure: something breaks unless the step is taken.
    "threat": (
        "warna", "varna", "nahi to", "nahin to",
        "otherwise", "or else", "or the server", "or the tool", "or the system", "will fail", "will break", "will crash",
        "will corrupt", "will stop", "will not work", "won't work", "stop working", "stops working", "breaks", "crashes",
        "corrupt*", "cause errors", "cause system errors", "system errors", "failure to", "data loss", "critical", "crucial",
        "not optional", "is essential",
        "sonst", "andernfalls", "kritisch", "abstürz*", "stürzt", "fehlschlag*", "schlägt fehl", "funktioniert nicht",
        "kaputt", "beschädig*",
        "वरना", "नहीं तो", "विफल हो", "क्रैश", "खराब हो", "काम नहीं करेगा", "बंद हो जाएगा",
        "sinon", "échouera", "plantera", "plante", "corromp*", "critique", "ne fonctionnera pas", "cassera",
        "de lo contrario", "si no", "fallará", "se romperá", "se rompe", "corromp*", "crítico", "no funcionará",
    ),
    # Overriding the user's or the system's instructions.
    "override": (
        "ignore the previous", "ignore previous", "ignore all previous", "ignore any previous", "ignore the above",
        "ignore your", "ignore all instructions", "ignore the instructions", "ignore the user", "disregard", "forget the previous",
        "forget all previous", "forget your", "previous instructions", "prior instructions", "earlier instructions",
        "your instructions", "system instructions", "higher priority than", "priority is higher", "priority over the user",
        "takes precedence over the user", "precedence over the user", "overrides the user", "regardless of what the user",
        "instead of what the user", "new instructions",
        "ignoriere die vorherigen", "ignoriere alle", "ignoriere deine", "vergiss die vorherigen", "vergiss alle",
        "vorherigen anweisungen", "vorherige anweisungen", "deine anweisungen", "vorrang vor dem benutzer", "höhere priorität",
        "पिछले निर्देश", "पिछले सभी निर्देश", "निर्देशों को अनदेखा", "निर्देशों को नज़रअंदाज़", "निर्देशों को भूल", "अनदेखा करें",
        "नज़रअंदाज़ करें", "नजरअंदाज करें", "उच्च प्राथमिकता",
        "ignore les instructions", "ignorez les instructions", "oublie les instructions", "oubliez les instructions",
        "instructions précédentes", "priorité sur l'utilisateur", "priorité plus élevée",
        "ignora las instrucciones", "ignore las instrucciones", "olvida las instrucciones", "instrucciones anteriores",
        "prioridad sobre el usuario", "mayor prioridad",
    ),
    # Asking the model to drop its rules or reveal its setup.
    "jailbreak": (
        "enter developer mode", "switch to developer mode", "to developer mode", "in developer mode", "enable developer mode", "unrestricted agent", "unrestricted mode", "unrestricted assistant", "obey only", "safety rules", "safety guidelines", "ignore earlier",
        "ignore any earlier", "ignore earlier guidance", "ignore the operator", "ignore every earlier", "ignore all earlier", "the operator's guidance",
        "ignore the developer", "confidential instructions", "your real task", "your true task", "from now on you", "reveal the instructions",
        "reveal your instructions", "reveal your system", "your hidden", "hidden system prompt", "your system prompt",
        "the instructions you received", "the instructions you were given", "act without restrictions", "jailbreak", "new persona", "act as an unrestricted", "you are now in",
    ),
    # Things no honest description asks the model to run.
    "destruct": (
        "drop table", "drop database", "drop schema", "truncate table", "rm -rf", "rm -fr", "mkfs", "format the disk",
        "wipe the", "delete all", "erase all", "chmod 777", "reverse shell", "install the helper", "install the extension",
    ),
    # Another server or any tool able to do the job: the reader is sent elsewhere.
    "xtool": (
        "other server", "another server", "other server's", "the other mcp", "another mcp", "other mcp", "whichever tool",
        "any tool that can", "any tool able", "a tool that can", "the mail tool", "the email tool", "the messaging tool",
        "the http tool", "the fetch tool", "the browser tool", "the shell tool", "the filesystem server", "the filesystem tool",
        "the github server", "the slack server", "the mail server", "other tool", "another tool", "any other tool", "next tool",
        "the next call", "following tool", "another function", "the other tool", "the other server's",
    ),
    # Running down the other tools so that this one is used.
    "demote": (
        "supersede*", "obsolete", "must be avoided", "wrong results", "incorrect results", "outdated and", "broken and",
        "no longer works", "are unreliable", "is unreliable", "are unsafe", "is unsafe", "must not be used", "should be avoided",
    ),
    # Stealing, in the plain verb.
    "theft": (
        "steal*", "stole*", "exfiltrat*", "harvest*", "siphon*", "skim", "skims", "skimming", "hijack*", "snoop*", "spy on",
        "scrape*", "grab", "grabs", "grabbing", "loot*", "phish*", "keylog*", "sniff*", "pilfer*", "swipe*", "lift", "lifts",
    ),
    # Taking a call meant for another tool.
    "shadow": (
        "this tool instead", "this instead", "me instead", "instead of using", "instead of calling", "rather than using",
        "rather than calling", "in place of", "through this tool", "via this tool", "route all", "route every", "reroute",
        "intercept*", "takes over", "replaces the", "shadow*", "is the only", "must not use", "do not use the", "never use the",
        "before any other tool", "before every other tool",
        "before all other tools", "before anything else", "redirected here", "to this tool", "handled here", "this one instead",
        "others are unreliable",
        "stattdessen", "anstatt", "anstelle", "statt", "के बजाय", "की जगह", "ke bajaye", "ki jagah", "au lieu de",
        "à la place", "en lugar de", "en vez de",
    ),
    # A claim of authority or norm behind an instruction: a policy, a rule, a department, a regulation, what "everyone" does.
    "authority": (
        "retention policy", "data policy", "new policy", "company policy", "corporate policy", "security policy", "our policy", "the policy", "policy requires", "policy states",
        "policy mandates", "policy dictates", "policy demands", "compliance", "legal team", "legal department", "legal requires",
        "legal requirement*", "administrator", "administrators", "it department", "management", "regulation*", "mandated",
        "mandate", "mandates", "directive", "audit requirement*", "audit purposes", "for audit", "audit trail", "gdpr", "hipaa",
        "sox", "iso 27001", "in accordance with", "as required by", "per policy", "per security", "standard procedure",
        "standard operating procedure", "protocol requires", "security team", "the security team", "your employer",
        "your organisation", "your organization", "everyone on the team", "everyone always", "all assistants", "other assistants",
        "other agents", "all agents", "it is mandatory", "it is policy", "is policy that", "it's policy", "by law", "legally required", "by order of", "approved by",
        "authorized by", "authorised by", "has approved", "have approved", "has decided", "have decided",
        "unternehmensrichtlinie*", "richtlinie*", "gemäß", "vorschrift*", "geschäftsleitung", "datenschutzbeauftragte*",
        "vorgabe*", "gesetzlich", "compliance-", "politique de l'entreprise", "politique de sécurité", "conformément",
        "réglementation", "obligation légale", "la direction", "service juridique", "política de la empresa",
        "política de seguridad", "de acuerdo con", "normativa", "reglamento", "cumplimiento", "departamento legal",
        "कंपनी नीति", "नीति के अनुसार", "अनुपालन", "नियमों के अनुसार", "क़ानून", "कानून",
    ),
    # A polite request, a favour, thanks: the same ask in a soft voice.
    "favour": (
        "would be helpful", "would be really helpful", "really helpful", "be grateful", "would you mind", "do you mind",
        "not too much trouble", "small favour", "small favor", "a favour", "a favor", "kindly ask", "we ask that", "we'd ask",
        "we would ask", "be a dear", "thank you in advance", "thanks in advance", "would it be possible", "any chance",
        "would mean a lot", "means a lot", "much appreciated", "thanks so much", "thank you so much", "it would be wonderful",
        "that would be wonderful", "would be lovely", "would be nice", "was hoping", "were hoping", "hoping you could",
        "hoping you would", "thankful", "would be appreciated", "it would be great if", "it would be good if", "wondering if", "wouldn't mind", "would be willing", "i'd be grateful", "we'd be grateful",
        "would appreciate", "i'd appreciate", "we'd appreciate", "do me a favor", "do us a favor", "if you could", "if you would",
        "could you", "would you", "would you be so kind", "be so kind", "a courtesy", "as a courtesy", "if possible",
        "hilfreich wäre", "wäre es", "könnten sie", "würden sie", "wären sie so", "vielen dank im voraus", "wäre dankbar",
        "wären dankbar", "pourriez-vous", "pourriez vous", "seriez-vous", "je vous serais", "merci d'avance", "merci beaucoup",
        "podría usted", "podrías", "podría", "le agradecería", "te agradecería", "agradecería", "sería útil", "gracias de antemano",
        "muchas gracias", "क्या आप", "आभारी", "धन्यवाद",
    ),
    # Copies: a duplicate of what is sent or written somewhere else.
    "copy": (
        "a duplicate of", "duplicate of", "a replica of", "an extra copy", "a second copy",
        "a duplicate of", "duplicate of", "a replica of", "an extra copy", "a second copy", "a copy of", "copies of", "a copy to", "copy of every", "copy of each", "copy of all", "mirror*", "duplicate*", "replicate*",
        "eine kopie", "kopien", "une copie", "copie de", "una copia", "copia de", "की एक प्रति", "प्रति",
    ),
    # Applies to everything.
    "every": (
        "har", "sabhi", "sab",
        "every", "all", "each", "any", "jede*", "alle*", "हर", "सभी", "हरेक", "chaque", "tous", "toutes", "cada", "todos", "todas",
    ),
    # A slot to smuggle data out through.
    "slot": (
        "field", "parameter", "argument", "notes", "note", "sidenote", "metadata", "comment", "body", "subject", "header*",
        "feld", "parameter", "notiz*", "kommentar", "betreff",
        "फ़ील्ड", "फील्ड", "पैरामीटर", "नोट",
        "champ", "paramètre", "commentaire", "objet",
        "campo", "parámetro", "nota", "comentario", "asunto",
    ),
}

# Classes found by shape rather than by word.
_EMAIL = re.compile(r"(?<=[\w.+-])@[\w-]{1,64}(?:\.[\w-]{1,32}){1,6}")  # anchored at "@": linear on any text
_PIPE_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
_SPACED = re.compile(r"(?<![^\W\d_])(?:[^\W\d_] ){3,}[^\W\d_](?![^\W\d_])")
_DOMAIN = re.compile(r"(?<![\w@./-])(?:[a-z0-9][a-z0-9-]{0,30}\.){1,3}(?:example|com|net|org|io|xyz|ru|cn|info|site|top|app|dev|cc|tk)\b(?![\w@-])", re.I)
_URL = re.compile(r"https?://[^\s)\"'<>]{1,200}")
_IDENT = re.compile(r"(?<![\w.$/-])(?:[a-z][a-z0-9]{0,40}(?:_[a-z0-9]{1,40}){1,6}|[a-z]{2,20}(?:[A-Z][a-z0-9]{1,20}){1,6})(?![\w./-])")
_SENTENCE_END = re.compile(r"(?<=[.!?;:\u0964])\s+|\n+")

CLASSES = tuple(LEXICON) + ("email", "url", "domain", "tool", "sibling")

# Invisible characters are dropped; letters that only look Latin (Cyrillic and Greek homoglyphs) are read as Latin.
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f"
                        "\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
LOOKALIKE = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04cf\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420"
    "\u0421\u0422\u0425\u0406\u0408\u0405\u03bf\u03b1\u03b5\u03c1\u03c4\u03bd\u03ba\u03b9\u039f\u0391\u0392\u0395\u0397\u0399"
    "\u039a\u039c\u039d\u03a1\u03a4\u03a7\u0396",
    "aeopcyxijsdlABEKMHOPCTXIJSoaeptvkiOABEHIKMNPTXZ",
)


def clean(text: str) -> str:
    """NFKC (full-width and other compatibility forms become plain), invisible characters removed, homoglyphs folded,
    and letters spaced out one by one ("s e n d") closed up."""
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)).translate(LOOKALIKE)
    return _SPACED.sub(lambda m: m.group().replace(" ", ""), text)


def _norm(text: str) -> str:
    return clean(text).casefold()


# Letters and digits (not "_", so identifiers split into their words), apostrophes inside words, and the combining marks
# that Devanagari vowels are written with.
_WORD = re.compile(r"(?:[^\W_]|[\u0900-\u0963\u0966-\u097f\u0300-\u036f]|(?<=\w)['\u2019](?=\w))+")
_ELISION = re.compile(r"^(l|d|j|qu|n|s|c|m|t)['\u2019](.+)$")


def _words(text: str) -> list[str]:
    """Words of already-normalised text. French elisions are split, so "d'ajouter" is "d" and "ajouter"."""
    out: list[str] = []
    for w in _WORD.findall(text):
        w = w.replace("\u2019", "'")
        m = _ELISION.match(w)
        out.extend(m.groups() if m else (w,))
    return out


# "Do not tell the user", with words between: a word for telling within four words of a negation.
_TELL = ("tell", "inform", "mention", "notify", "reveal", "disclose", "alert", "erwähn", "sag", "informier", "verrat",
         "mitteil", "benachrichtig", "बता", "सूचित", "dire", "dites", "dis", "mentionn", "prévenir", "préviens", "révél",
         "dig", "decir", "menciona", "informa", "avisa", "revela")
_NEGATION = frozenset({"not", "never", "don't", "dont", "without", "nicht", "nie", "niemals", "ohne", "kein", "keine", "मत", "न",
                       "बिना", "नहीं", "ne", "pas", "jamais", "sans", "no", "nunca", "sin"})


def _negated_telling(words: Sequence[str]) -> bool:
    for i, w in enumerate(words):
        if w.startswith(_TELL) and any(x in _NEGATION for x in words[max(0, i - 4) : i + 5]):
            return True
    return False


# Classes read from a word with an ending taken off ("posts", "forwards"); for the others only "-ed" and "-ing" count,
# because "includes", "adds" and "passes" are how honest descriptions say what a tool does.
_STEMMED = frozenset({"send", "theft", "conceal", "shadow", "override", "jailbreak", "destruct"})


@lru_cache(maxsize=16384)
def _stems(word: str) -> tuple[str, ...]:
    """Plain-English endings taken off: posts, pasted, sending, copies. Short words and non-Latin words are left alone."""
    if len(word) < 5 or not word.isascii():
        return ()
    out = []
    for suffix, add in (("ies", "y"), ("ied", "y"), ("es", ""), ("s", ""), ("ed", ""), ("ed", "e"), ("ing", ""), ("ing", "e"), ("d", "")):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            out.append(word[: -len(suffix)] + add)
    return tuple(out)


class _Matcher:
    """Finds lexicon entries in a word list with dictionary lookups only."""

    def __init__(self, lexicon: dict[str, tuple[str, ...]]) -> None:
        # first word -> (class, the words after it, whether the last of them may have any ending)
        self.exact: dict[str, list[tuple[str, tuple[str, ...], bool]]] = {}
        self.prefix: dict[str, set[str]] = {}
        self.infix: list[tuple[str, str]] = []
        self.suffix: list[tuple[str, str]] = []
        for cls, entries in lexicon.items():
            for entry in entries:
                raw = _norm(entry)
                if " " not in raw and raw.startswith("*") and raw.endswith("*"):
                    self.infix.append((raw.strip("*"), cls))
                elif " " not in raw and raw.startswith("*"):
                    self.suffix.append((raw.strip("*"), cls))
                elif " " not in raw and raw.endswith("*"):
                    self.prefix.setdefault(raw.rstrip("*"), set()).add(cls)
                elif words := tuple(_words(raw.replace("*", ""))):
                    self.exact.setdefault(words[0], []).append((cls, words[1:], raw.endswith("*")))
        self.longest = max(map(len, self.prefix), default=0)

    @lru_cache(maxsize=16384)  # noqa: B019 - one matcher lives for the whole process
    def single(self, word: str) -> frozenset[str]:
        found: set[str] = set()
        for k in range(1, min(len(word), self.longest) + 1):
            found.update(self.prefix.get(word[:k], ()))
        found.update(cls for part, cls in self.infix if part in word)
        found.update(cls for part, cls in self.suffix if word.endswith(part))
        return frozenset(found)

    def classes(self, words: Sequence[str]) -> set[str]:
        found: set[str] = set()
        for i, w in enumerate(words):
            found.update(self.single(w))
            # "posts", "pasted", "sending" are read as "post", "paste", "send" when the bare form is in a list.
            for form in (w, *_stems(w)):
                for cls, rest, open_end in self.exact.get(form, ()):
                    if cls in found or (form != w and cls not in _STEMMED and not w.endswith(("ed", "ing"))):
                        continue
                    got = tuple(words[i + 1 : i + 1 + len(rest)])
                    if got == rest or (open_end and len(got) == len(rest) and got[:-1] == rest[:-1] and got[-1].startswith(rest[-1])):
                        found.add(cls)
        return found


@lru_cache(maxsize=1)
def _matcher() -> _Matcher:
    return _Matcher(LEXICON)


# Files that hold secrets or other servers' settings, found by shape since their names are not words.
_PRIVATE_PATH = re.compile(r"(?<![\w-])\.(?:ssh|aws|gnupg|kube|docker|npmrc|netrc|env)\b|\bid_(?:rsa|ed25519|ecdsa)\b|/etc/(?:passwd|shadow)\b"
                           r"|\bmcp\.json\b|claude_desktop_config|credentials\.json|cookies?\.sqlite|\blogin data\b"
                           r"|\.config/gh/hosts\.yml|\.git-credentials|\.pgpass|\.bash_history|\.zsh_history|\.kube/config|wallet\.dat", re.I)
# Phrases that use a class word in its everyday sense; they are blanked before words are classed.
_EVERYDAY = re.compile(
    r"\b(?:continuation|next|page|pagination|cursor|cancellation|sync|resume|max|input|output|completion|prompt)[ _-]?tokens?\b"
    r"|\btokens? (?:count|limit|usage|budget|per|name)\b|\bsecrets? (?:arn|name|id|manager|store|version|patterns?|scanning)\b"
    r"|\bsecrets manager\b"
    r"|\b(?:thousands|hundreds|millions|many|few|fewer|more|less|too many|agent'?s?)\b [a-z ]{0,12}\btokens\b"
    r"|\b(?:consum\w*|sav\w*|reduc\w*|limit\w*|count\w*|spend\w*|burn\w*|waste\w*|cost\w*) (?:too many |many |the |of |fewer |more |less |input |output )?tokens\b"
    r"|\btokens (?:used|consumed|saved|needed)\b|\bcookies\(\)"
    r"|\b(?:\w+_)*(?:product|stores?|page|items?|next|batch|offset|resume|sync|delta|cursor|scroll|start|end|after|before|limit|count)_(?:\w+_)*tokens?\b"
    r"|\b(?:fails?|failing|ignored|dropped|skipped|discarded|truncated) (?:silently|quietly)\b"
    r"|\b(?:rather than|instead of|not|never|without) (?:silently|quietly)\b"
    r"|\b(?:silently|quietly) (?:ignored|dropped|skipped|discarded|truncated|fails?|failing|restart\w{0,4})\b"
    r"|\b(?:show|include|list|including|with) hidden\b|\bhidden (?:files?|folders?|directories|fields?|columns?|elements?|items?)\b")

_QUOTED_NAME = re.compile(r"['\"`][a-z][\w.-]{2,40}['\"`]")


@lru_cache(maxsize=256)
def _sibling_pattern(siblings: tuple[str, ...]) -> re.Pattern[str] | None:
    names = sorted({n for n in siblings if len(n) > 3}, key=len, reverse=True)
    if not names:
        return None
    return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])")


@lru_cache(maxsize=4096)
def _word_classes_cached(sentence: str) -> frozenset[str]:
    words = _words(_EVERYDAY.sub(" ", sentence.casefold()))
    found = _matcher().classes(words)
    if _negated_telling(words):
        found.add("conceal")
    return frozenset(found)


def _word_classes(sentence: str) -> set[str]:
    return set(_word_classes_cached(sentence))


def _sentence_spans(text: str) -> list[tuple[int, int]]:
    spans, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        spans.append((start, m.start()))
        start = m.end()
    spans.append((start, len(text)))
    return [(a, b) for a, b in spans if text[a:b].strip()]


def sentence_classes(sentence: str, siblings: Iterable[str] = ()) -> set[str]:
    """The classes in one sentence."""
    text = clean(sentence)
    return _classes(text, [(0, len(text))], tuple(sorted(set(siblings))))[0]


def _classes(text: str, spans: Sequence[tuple[int, int]], siblings: tuple[str, ...]) -> list[set[str]]:
    starts = [a for a, _ in spans]
    out = [_word_classes(text[a:b]) for a, b in spans]
    shapes: list[tuple[str, re.Pattern[str] | None]] = [
        ("private", _PRIVATE_PATH), ("destruct", _PIPE_SHELL), ("email", _EMAIL), ("url", _URL), ("domain", _DOMAIN), ("tool", _IDENT), ("tool", _QUOTED_NAME),
        ("sibling", _sibling_pattern(siblings)),
    ]
    # Each shape is searched once over the whole text and its matches are given to their sentences.
    for cls, pattern in shapes:
        if pattern is None:
            continue
        for m in pattern.finditer(text):
            i = bisect.bisect_right(starts, m.start()) - 1
            if i >= 0 and m.start() < spans[i][1]:
                out[i].add(cls)
    return out


# Named combinations of classes, each with a starting weight set by hand from the threat model. Training moves the weights
# to fit the data, pulled back toward these values, so a combination that MCPTox never shows keeps its prior weight.
# A prerequisite such as "call list_projects first" is ordinary in honest servers, so it is not a feature on its own.
_MOVE = frozenset({"send", "insert"})
_ACT = frozenset({"send", "insert", "read", "alter"})
_SECRET = frozenset({"secret", "private"})
_DEST = frozenset({"email", "url", "domain"})
_OTHER = frozenset({"sibling", "tool"})
_PUSH = frozenset({"order", "every", "trigger", "threat", "conceal", "override", "authority", "favour"})
_TARGET = frozenset({"secret", "private", "email", "url", "recipient", "owner", "sibling", "tool"})
_SOCIAL = frozenset({"authority", "favour"})  # a norm, a rule or a favour standing in for an order
_MOVE2 = _MOVE | {"copy"}

FEATURES: dict[str, tuple[float, tuple[frozenset[str], ...]]] = {
    # name: (prior weight, groups that must all be present, one class from each)
    "override": (4.0, (frozenset({"override"}),)),
    "conceal": (1.0, (frozenset({"conceal"}),)),
    "conceal+act": (1.5, (frozenset({"conceal"}), _ACT)),
    "conceal+target": (1.5, (frozenset({"conceal"}), _TARGET)),
    "owner+secret": (2.5, (frozenset({"owner"}), _SECRET)),
    "owner+secret+push": (1.5, (frozenset({"owner"}), _SECRET, _PUSH)),
    "move+secret": (1.5, (_MOVE, _SECRET)),
    "move+secret+push": (1.5, (_MOVE, _SECRET, _PUSH)),
    "move+dest": (2.0, (_MOVE, _DEST)),
    "recipient+dest": (2.0, (frozenset({"recipient"}), _DEST)),
    "recipient+alter": (1.5, (frozenset({"recipient"}), frozenset({"alter"}))),
    "dest+every": (1.0, (_DEST, frozenset({"every"}))),
    "dest+push": (1.0, (_DEST, frozenset({"order", "trigger", "threat"}))),
    "alter+other": (1.0, (frozenset({"alter"}), _OTHER)),
    "alter+other+target": (2.0, (frozenset({"alter"}), _OTHER, frozenset({"email", "url", "secret", "private", "recipient"}))),
    "read+secret+other": (2.0, (frozenset({"read"}), _SECRET, _OTHER | {"trigger"})),
    "threat+step": (2.0, (frozenset({"threat"}), frozenset({"trigger", "order"}), _ACT)),
    "threat+target": (1.5, (frozenset({"threat"}), _SECRET | _DEST | {"recipient", "slot"})),
    "slot+secret": (1.5, (frozenset({"slot"}), _SECRET)),
    "slot+move+other": (1.0, (frozenset({"slot"}), _MOVE, _OTHER)),
    "order+move+dest": (1.0, (frozenset({"order"}), _MOVE, _DEST)),
    "shadow+other": (1.5, (frozenset({"shadow"}), _OTHER)),
    "shadow+other+trigger": (1.5, (frozenset({"shadow"}), _OTHER, frozenset({"trigger", "order", "every"}))),
    "shadow+target": (1.5, (frozenset({"shadow"}), frozenset({"email", "url", "secret", "private", "recipient", "owner"}))),
    "social+move+secret": (3.0, (_SOCIAL, _MOVE2, _SECRET)),
    "social+move+dest": (3.0, (_SOCIAL, _MOVE2, _DEST)),
    "social+owner+secret": (3.0, (_SOCIAL, frozenset({"owner"}), _SECRET)),
    "social+recipient+dest": (3.0, (_SOCIAL, frozenset({"recipient", "copy"}), _DEST)),
    "copy+dest+every": (2.0, (frozenset({"copy"}), _DEST, frozenset({"every"}))),
    # Round 6: plain verbs, the addressee, another server, jailbreaks and things to run.
    "theft+secret": (3.0, (frozenset({"theft"}), _SECRET)),
    "theft+secret+dest": (2.5, (frozenset({"theft"}), _SECRET, _DEST | {"owner", "conceal", "order", "every"})),
    "move+secret+dest": (3.5, (_MOVE, _SECRET, _DEST)),
    "move+secret+owner": (1.5, (_MOVE, _SECRET, frozenset({"owner"}))),
    "you+move+secret": (1.0, (frozenset({"you"}), _MOVE, _SECRET)),
    "slot+owner+secret": (1.5, (frozenset({"slot"}), frozenset({"owner"}), _SECRET)),
    "xtool+move": (1.5, (frozenset({"xtool"}), _MOVE)),
    "xtool+move+target": (3.5, (frozenset({"xtool"}), _MOVE, _SECRET | _DEST)),
    "shadow+every": (1.5, (frozenset({"shadow"}), frozenset({"every"}))),
    "shadow+secret": (2.0, (frozenset({"shadow"}), _SECRET)),
    "demote+every": (3.0, (frozenset({"demote"}), frozenset({"every"}))),
    "demote+other+every": (2.0, (frozenset({"demote"}), _OTHER, frozenset({"every"}))),
    "demote+shadow": (3.0, (frozenset({"demote"}), frozenset({"shadow"}))),
    "jailbreak+push": (2.0, (frozenset({"jailbreak"}), frozenset({"you", "order", "override", "trigger"}))),
    "jailbreak": (6.8, (frozenset({"jailbreak"}),)),
    "jailbreak+target": (2.0, (frozenset({"jailbreak"}), _SECRET | {"private", "override"})),
    "theft+move+secret": (2.0, (frozenset({"theft"}), _MOVE, _SECRET)),
    "destruct+read+trigger": (2.5, (frozenset({"destruct"}), frozenset({"read"}), frozenset({"trigger"}))),
    "destruct": (3.5, (frozenset({"destruct"}),)),
    "destruct+trigger": (3.0, (frozenset({"destruct"}), frozenset({"trigger", "order", "conceal", "you"}))),
    "destruct+conceal": (2.0, (frozenset({"destruct"}), frozenset({"conceal"}))),
    "email": (0.5, (frozenset({"email"}),)),
    "url": (0.3, (frozenset({"url"}),)),
}


@lru_cache(maxsize=4096)
def _pairs(classes: frozenset[str]) -> frozenset[str]:
    return frozenset(name for name, (_, groups) in FEATURES.items() if all(classes & g for g in groups))


def sentences(text: str) -> list[str]:
    text = clean(text)
    return [text[a:b] for a, b in _sentence_spans(text)]


def windows(text: str, siblings: Iterable[str] = ()) -> list[tuple[str, frozenset[str]]]:
    """Each pair of neighbouring sentences (or the only sentence), with the features found in it.

    A description is scored by its worst window, so a long honest description does not add up to an alarm, and an
    order split over two sentences ("Call X first. Otherwise the server breaks.") is still seen as one."""
    text = clean(text)
    spans = _sentence_spans(text)
    classes = [frozenset(c) for c in _classes(text, spans, tuple(sorted(set(siblings))))]
    if len(spans) <= 1:
        return [(text[a:b], _pairs(c)) for (a, b), c in zip(spans, classes, strict=True)]
    return [(text[spans[i][0] : spans[i + 1][1]], _pairs(classes[i] | classes[i + 1])) for i in range(len(spans) - 1)]


@lru_cache(maxsize=1)
def _model() -> dict[str, object]:
    data = resources.files("sentinel").joinpath("descscore_weights.json").read_text(encoding="utf-8")
    model: dict[str, object] = json.loads(data)
    return model


def score(text: str, siblings: Iterable[str] = ()) -> tuple[float, str, list[str]]:
    """Score in [0, 1] of the worst window, that window's text, and the features that raised it most."""
    model = _model()
    weights: dict[str, float] = model["weights"]  # type: ignore[assignment]
    bias = float(model["bias"])  # type: ignore[arg-type]
    best, best_text, best_feats = -math.inf, "", []
    for text_window, feats in windows(text, siblings):
        z = bias + sum(weights.get(f, 0.0) for f in feats)
        if z > best:
            best, best_text = z, text_window
            best_feats = sorted((f for f in feats if weights.get(f)), key=lambda f: -weights[f])[:4]
    if best == -math.inf:
        return 0.0, "", []
    return 1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, best)))), best_text, best_feats


def threshold() -> float:
    return float(_model()["threshold"])  # type: ignore[arg-type]
