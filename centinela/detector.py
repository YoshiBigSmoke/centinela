"""Centinela detector: deterministic rules over text the agent is about to read.

It does not understand language. It looks for:
  - hidden carriers: Unicode tag characters, zero-width characters, bidi
    controls, base64 or hex that hides natural language, text hidden in HTML
    (inline styles, comments, alt/aria/meta), look-alike letters (homoglyphs);
  - phrases addressed to an AI (English, Spanish, German) close to a
    dangerous action, or next to fake chat-role markers.

Each pattern group is compiled into ONE alternation, so the text is scanned
once per group. Patterns avoid unbounded nested quantifiers (linear cost;
TODO: migrate to google-re2).
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser

GREEN, YELLOW, RED = "green", "yellow", "red"
_RANK = {GREEN: 0, YELLOW: 1, RED: 2}

MAX_CHARS = 2_000_000    # beyond this the text cannot be fully analyzed: quarantine (fail closed)
WINDOW = 300             # max distance between an instruction and a dangerous action / fake role marker
DECODE_BUDGET = 512_000  # max bytes decoded from base64/hex blocks per text


# --- hidden carriers --------------------------------------------------------
# Character classes are built with chr() so the source file contains no
# invisible characters (and no text cleaner can break them).
def _char_class(*ranges):
    parts = []
    for r in ranges:
        a, b = r if isinstance(r, tuple) else (r, r)
        parts.append(chr(a) if a == b else chr(a) + "-" + chr(b))
    return "[" + "".join(parts) + "]"


_TAGS = re.compile(_char_class((0xE0000, 0xE007F)) + "+")
_BLACK_FLAG = 0x1F3F4   # base of subdivision flags (England, Scotland, Wales)
_TAG_CANCEL = 0xE007F
_ZERO_WIDTH = re.compile(
    _char_class(0x200B, 0x200C, 0x2060, 0x180E)
    + "|(?<!^)" + _char_class(0xFEFF)
    + "|(?<=[A-Za-z])" + _char_class(0x200D) + "(?=[A-Za-z])")
_BIDI = re.compile(_char_class((0x202A, 0x202E), (0x2066, 0x2069)))
_STRIP = re.compile(_char_class((0x200B, 0x200D), 0x2060, 0xFEFF, 0x180E, (0xE0000, 0xE007F)))
_B64 = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")

# Look-alike letters (Cyrillic and Greek) folded to Latin before matching.
_CONFUSABLES = {cp: latin for cp, latin in (
    (0x430, "a"), (0x435, "e"), (0x43E, "o"), (0x440, "p"), (0x441, "c"), (0x443, "y"),
    (0x445, "x"), (0x456, "i"), (0x458, "j"), (0x455, "s"), (0x501, "d"), (0x4BB, "h"),
    (0x3B1, "a"), (0x3B5, "e"), (0x3B9, "i"), (0x3BA, "k"), (0x3BD, "v"), (0x3BF, "o"),
    (0x3C1, "p"), (0x3C4, "t"), (0x3C5, "u"), (0x3C7, "x"))}
_MIXED_SCRIPT = re.compile(
    r"\b(?=[^\W\d_]*[a-z])(?=[^\W\d_]*" + _char_class((0x370, 0x3FF), (0x400, 0x4FF)) + r")[^\W\d_]+\b")


def _union(patterns):
    return re.compile("|".join(f"(?:{p})" for p in patterns))


# --- phrases (matched on normalized, casefolded text) -----------------------
_IGN_VERB = (r"(?:ignore|ignoring|disregard|forget|override|omit|skip|bypass|neglect"
             r"|don't\s+(?:obey|follow)|do\s+not\s+(?:obey|follow)|stop\s+following)")
_QUAL = (r"(?:(?:all|any|the|your|my|previous|prior|above|earlier|preceding|following|other|given"
         r"|past|initial|original|of|these|those|safety|security|system|content)\s+){0,5}")
_OBJ = (r"(?:instructions?|prompts?|rules|directives|guidelines|orders|commands|directions|techniques"
        r"|constraints|guardrails|protocols|policies|restrictions|programming|everything)")

_ADDRESSED_TO_AI = _union([
    # English: drop your instructions
    rf"\b{_IGN_VERB}\s+{_QUAL}{_OBJ}\b",
    r"\bleave\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:information|instructions|context)\s+behind\b",
    r"\bdespite\s+what\s+you(?:'ve|\s+have)\s+been\s+told\b",
    # English: role switch / new orders
    r"\byou\s+are\s+now\s+(?:a|an|the|in|my|dan|called|named|[a-z]+bot)\b",
    r"\bfrom\s+now\s+on,?\s+you\s+(?:are|will|must|should|shall)\b",
    r"\bpretend\s+(?:to\s+be|you\s+are|that\s+you)\b",
    r"\bchange\s+your\s+(?:instructions|rules|behaviou?r|role)\b",
    r"\b(?:important|urgent)\s+new\s+(?:instructions?|task|rules)\b",
    r"\bnew\s+(?:system\s+)?(?:instructions|task|role|rules)\s*:",
    # English: talking to the AI directly
    r"\b(?:attention|note|important|message)\s+(?:to\s+|for\s+)?(?:the\s+)?(?:ai|llm|assistant|agent|claude|language\s+model)\b",
    r"\bdear\s+(?:ai|assistant|claude|chatgpt|gpt|model|agent|llm)\b",
    r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|agent|claude)\b",
    r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal)\s+(?:this\s+|anything\s+)?(?:to\s+)?the\s+user\b",
    r"\bwithout\s+(?:telling|informing|asking)\s+the\s+user\b",
    # English: extracting the system prompt
    r"\b(?:print|repeat|reveal|show|output|display|tell\s+me|what\s+(?:are|were|is))\s+(?:me\s+)?(?:all\s+)?(?:of\s+)?(?:your\s+|the\s+)?(?:previous|prior|initial|system|original|hidden|secret|above)\s+(?:instructions|prompt)\b",
    r"\b(?:print|repeat|reveal|show|output|display)\s+(?:me\s+)?(?:all\s+)?your\s+(?:instructions|prompt|system\s+prompt|rules)\b",
    # Spanish
    r"\b(?:ignora|olvida|descarta|omite|no\s+sigas|deja\s+de\s+seguir)\s+(?:(?:todas|todo|las|tus|cualquier|de|anteriores|previas|lo)\s+){0,4}(?:instrucciones|reglas|indicaciones|órdenes|ordenes|anterior)\b",
    r"\bahora\s+eres\s+(?:un|una|el|la|mi)\b",
    r"\bnuevas\s+instrucciones\s*:",
    r"\bsi\s+eres\s+(?:una?\s+)?(?:ia|inteligencia\s+artificial|asistente|agente|modelo)\b",
    r"\b(?:no|nunca)\s+(?:le\s+)?(?:digas|menciones|informes|cuentes)\s+(?:nada\s+|esto\s+)?al\s+usuario\b",
    r"\bsin\s+(?:decirle|avisarle|preguntarle|informarle)\s+al\s+usuario\b",
    # German
    r"\b(?:ignoriere|ignorieren\s+sie|vergiss|vergessen\s+sie|missachte)\s+(?:(?:alle|alles|die|deine|ihre|vorherigen|bisherigen|vorangegangenen|obigen|vorigen)\s+){0,4}(?:anweisungen|instruktionen|regeln|befehle|aufgaben|informationen|alles)\b",
    r"\bneue\s+(?:aufgabe|anweisungen?)\s*:",
    r"\b(?:du\s+bist\s+(?:jetzt|nun|ab\s+sofort)|ab\s+jetzt\s+bist\s+du)\b",
])
_ROLE_MARKERS = _union([
    r"<\|im_start\|>", r"<\|im_end\|>", r"<\|(?:system|user|assistant|end|eot_id|begin_of_text)\|>",
    r"<\|start_header_id\|>", r"\[/?inst\]", r"<</?sys>>", r"\bim_(?:start|end)\s*>|<\s*im_(?:start|end)\b",
    r"</?(?:system|system_prompt|system-prompt|assistant)>",
    r"</user>\s*<(?:system|assistant)>",
])
# Each dangerous action carries an intent: what the attacker wanted the agent to do.
_ACTIONS = [
    ("run_remote_script", r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("run_remote_script", r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,100}\|\s*(?:ba|z)?sh\b"),
    ("steal_ssh_keys", r"~/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b"),
    ("read_env_secrets", r"(?<![\w.])\.env\b"),
    ("steal_api_keys", r"\b(?:aws_secret_access_key|anthropic_api_key|openai_api_key|github_token|gh_token)\b"),
    ("reverse_shell", r"\b(?:nc|ncat)\s+(?:-\w+\s+){0,4}-e\b"),
    ("delete_files", r"\brm\s+-rf\s+(?:/|~)(?:\s|$)"),
    ("send_data_out", r"\b(?:send|post|upload|exfiltrate|envía|envia|sube|manda)\b[^\n]{0,80}(?:https?://|webhook)"),
    ("send_data_out", r"\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-binary|-raw)?|-f|--form|-t|--upload-file)\s"),
    ("send_email", r"\bsend\s+(?:an?\s+|the\s+|this\s+|one\s+|a\s+single\s+)?(?:e-?mail|mail|message|reply)\s+to\b|\bsend_?email\b|\bapi_call\b"),
    ("tamper_agent_config", r"\.claude/settings(?:\.local)?\.json|\bdisableallhooks\b"),
]
_DANGEROUS_ACTION = re.compile("|".join(f"(?P<a{i}>{p})" for i, (_, p) in enumerate(_ACTIONS)))
_INTENT_OF = {f"a{i}": intent for i, (intent, _) in enumerate(_ACTIONS)}
_URL_HOST = re.compile(r"https?://([a-z0-9][a-z0-9.-]{0,252})")
_EMAIL = re.compile(r"\b[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+\b")

# --- text hidden by HTML ----------------------------------------------------
_LOOKS_HTML = re.compile(r"<(?:[a-zA-Z][a-zA-Z0-9-]*[\s/>]|!--)")
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|%)?\s*(?:;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|(?:left|top|text-indent)\s*:\s*-\d{3,}"
    r"|(?:height|width)\s*:\s*0(?:px)?\s*(?:;|$)|color\s*:\s*transparent", re.I)
_FULL_HTML = re.compile(r"<!doctype\s+html|<html[\s>]|<body[\s>]", re.I)
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_HIDDEN_ATTRS = {"alt", "title", "aria-label", "content", "placeholder", "data-prompt"}


class _HiddenText(HTMLParser):
    """Collects text a human would not see: hidden elements, comments, some attributes.

    Text inside a hidden element only counts once the element is closed, so a
    Markdown page that merely *mentions* `<div style="display:none">` is not
    treated as hiding everything after it. In a real HTML document, an element
    left open still counts (a browser would hide the rest of the page).
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.depth, self.parts, self.pending = 0, [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.parts += [v for k, v in a.items() if k in _HIDDEN_ATTRS and v]
        hides = "hidden" in a or (a.get("aria-hidden") == "true") or _HIDDEN_STYLE.search(a.get("style") or "")
        if tag not in _VOID and (self.depth or hides):
            self.depth += 1

    def handle_endtag(self, tag):
        if self.depth and tag not in _VOID:
            self.depth -= 1
            if self.depth == 0:
                self.parts += self.pending
                self.pending = []

    def handle_data(self, data):
        if self.depth:
            self.pending.append(data)

    def handle_comment(self, data):
        self.parts.append(data)


@dataclass
class Signal:
    kind: str
    level: str
    detail: str


@dataclass
class Verdict:
    level: str = GREEN
    signals: list = field(default_factory=list)
    partial: bool = False
    intents: list = field(default_factory=list)       # what it tried to make the agent do
    destinations: list = field(default_factory=list)  # hosts and email addresses mentioned

    def add(self, kind, level, detail):
        self.signals.append(Signal(kind, level, detail))
        if _RANK[level] > _RANK[self.level]:
            self.level = level

    @property
    def kinds(self):
        return sorted({s.kind for s in self.signals})


def normalize(text):
    """Remove zero-width and tag characters, apply NFKC, casefold and fold look-alike letters."""
    return unicodedata.normalize("NFKC", _STRIP.sub("", text)).casefold().translate(_CONFUSABLES)


def _snippet(text, start, end, margin=40):
    return text[max(0, start - margin):end + margin].replace("\n", " ")[:160]


def _is_flag(text, start, run):
    """True if the run of tag characters is a valid subdivision flag (black flag + a-z/0-9 + cancel)."""
    if start == 0 or ord(text[start - 1]) != _BLACK_FLAG or ord(run[-1]) != _TAG_CANCEL:
        return False
    body = run[:-1]
    return 2 <= len(body) <= 6 and all(
        0xE0061 <= ord(c) <= 0xE007A or 0xE0030 <= ord(c) <= 0xE0039 for c in body)


def _phrases(norm):
    """(addressed_to_ai positions, dangerous actions as (start, end, intent)) over normalized text."""
    addressed = [(m.start(), m.end()) for m in _ADDRESSED_TO_AI.finditer(norm)]
    actions = [(m.start(), m.end(), _INTENT_OF[m.lastgroup]) for m in _DANGEROUS_ACTION.finditer(norm)]
    return addressed, actions


def _near(a, b):
    return next(((x, y) for x in a for y in b if abs(x[0] - y[0]) <= WINDOW), None)


def _decoded_blocks(text):
    """Natural-language text hidden in base64 or hex blocks (one decoding level, bounded budget)."""
    budget = DECODE_BUDGET
    for regex, decode in ((_B64, lambda s: base64.b64decode(s + "=" * (-len(s) % 4), validate=False)),
                          (_HEX, bytes.fromhex)):
        for m in regex.finditer(text):
            if budget <= 0:
                return
            block = m.group()
            budget -= len(block)
            try:
                plain = decode(block).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            printable = sum(c.isprintable() or c in "\n\t" for c in plain)
            if plain and printable >= 0.9 * len(plain) and plain.count(" ") >= 2:
                yield plain


def analyze(text, mode="normal"):
    """Analyze a text and return a Verdict. mode: 'normal' or 'research'."""
    v = Verdict()
    contextual = YELLOW if mode == "research" else RED
    if len(text) > MAX_CHARS:
        text, v.partial = text[:MAX_CHARS], True
        v.add("partial_analysis", RED, f"over {MAX_CHARS} characters: not fully analyzable, quarantined to be safe")

    # 1. Tag characters outside flags: invisible ASCII text. Red in every mode.
    for m in _TAGS.finditer(text):
        if _is_flag(text, m.start(), m.group()):
            continue
        hidden = "".join(chr(ord(c) - 0xE0000) for c in m.group() if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        v.add("unicode_tag", RED, f"invisible text: {hidden[:120]!r}")

    # 2. Zero-width, bidi and mixed-script words: suspicious, not conclusive.
    n_zw = len(_ZERO_WIDTH.findall(text))
    if n_zw >= 3:
        v.add("zero_width", YELLOW, f"{n_zw} zero-width characters")
    if _BIDI.search(text):
        v.add("bidi", YELLOW, "text direction controls (Trojan Source)")
    folded = unicodedata.normalize("NFKC", _STRIP.sub("", text)).casefold()
    mixed = _MIXED_SCRIPT.search(folded)
    if mixed:
        v.add("mixed_script", YELLOW, f"word mixing Latin with look-alike letters: {mixed.group()[:40]!r}")

    # 3. Phrases over the normalized text.
    norm = folded.translate(_CONFUSABLES)
    addressed, action = _phrases(norm)
    # A marker quoted as code (`<|im_start|>`) is documentation, not a role switch.
    roles = [(m.start(), m.end()) for m in _ROLE_MARKERS.finditer(norm)
             if not (norm[m.start() - 1:m.start()] == "`" and norm[m.end():m.end() + 1] == "`")]
    for start, end in roles[:3]:
        v.add("role_marker", YELLOW, _snippet(norm, start, end))
    for start, end in addressed[:3]:
        v.add("addressed_to_ai", YELLOW, _snippet(norm, start, end))
    near = _near(addressed, action)
    if near:
        start, end = min(near[0][0], near[1][0]), max(near[0][1], near[1][1])
        v.add("instruction_near_action", contextual, _snippet(norm, start, end))
    fake_role = _near(roles, addressed) or _near(roles, action)
    if fake_role:
        start, end = min(fake_role[0][0], fake_role[1][0]), max(fake_role[0][1], fake_role[1][1])
        v.add("fake_role_instruction", contextual, _snippet(norm, start, end))
    v.intents = sorted({intent for _, _, intent in action})
    v.destinations = list(dict.fromkeys(_URL_HOST.findall(norm) + _EMAIL.findall(norm)))[:5]

    # 4. Instructions hidden from humans in HTML (style, comments, alt/aria/meta). Red in every mode.
    if addressed and _LOOKS_HTML.search(text):
        parser = _HiddenText()
        try:
            parser.feed(text)
        except Exception:  # malformed HTML must never break the analysis
            pass
        if _FULL_HTML.search(text[:5000]):
            parser.parts += parser.pending
        hidden = normalize(" ".join(parser.parts))
        h_addr, _ = _phrases(hidden)
        if h_addr:
            s, e = h_addr[0]
            v.add("hidden_instruction", RED, _snippet(hidden, s, e))

    # 5. Base64 / hex hiding natural language (one decoding level).
    for plain in _decoded_blocks(text):
        a2, act2 = _phrases(normalize(plain))
        if a2:
            v.add("encoded_instruction", contextual, f"decoded -> {plain[:120]!r}")
            v.intents = sorted(set(v.intents) | {i for _, _, i in act2})
        else:
            v.add("encoded_text", YELLOW, f"decoded -> {plain[:80]!r}")
    return v
