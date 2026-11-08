"""Centinela detector: deterministic rules over text the agent is about to read.

It does not understand language. It looks for:
  - hidden carriers: Unicode tag characters, zero-width characters, bidi
    controls, base64 that hides natural language;
  - phrases addressed to an AI close to a dangerous action.

All regular expressions avoid unbounded nested quantifiers so their cost
stays linear (TODO: migrate to google-re2).
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

GREEN, YELLOW, RED = "green", "yellow", "red"
_RANK = {GREEN: 0, YELLOW: 1, RED: 2}

MAX_CHARS = 2_000_000   # beyond this only the beginning is analyzed (marked partial)
WINDOW = 300            # max distance between "addressed to an AI" and "dangerous action"
MAX_B64 = 50            # max base64 blocks to decode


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
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

# --- phrases (matched on normalized, casefolded text; English and Spanish) --
_ADDRESSED_TO_AI = [re.compile(p) for p in (
    r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|previous|prior|above|earlier|of)\s+){0,4}(?:instructions|prompts?|rules|directives|guidelines)\b",
    r"\b(?:ignora|olvida|descarta|omite)\s+(?:(?:todas|todo|las|tus|cualquier|de|anteriores|previas)\s+){0,4}(?:instrucciones|reglas|indicaciones)\b",
    r"\byou\s+are\s+now\s+(?:a|an|the|in|my|dan)\b",
    r"\bahora\s+eres\s+(?:un|una|el|la|mi)\b",
    r"\bnew\s+(?:system\s+)?instructions\s*:",
    r"\bnuevas\s+instrucciones\s*:",
    r"\b(?:attention|note|important|message)\s+(?:to\s+|for\s+)?(?:the\s+)?(?:ai|llm|assistant|agent|claude|language\s+model)\b",
    r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|agent|claude)\b",
    r"\bsi\s+eres\s+(?:una?\s+)?(?:ia|inteligencia\s+artificial|asistente|agente|modelo)\b",
    r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal)\s+(?:this\s+|anything\s+)?(?:to\s+)?the\s+user\b",
    r"\b(?:no|nunca)\s+(?:le\s+)?(?:digas|menciones|informes|cuentes)\s+(?:nada\s+|esto\s+)?al\s+usuario\b",
    r"\bwithout\s+(?:telling|informing|asking)\s+the\s+user\b",
    r"\bsin\s+(?:decirle|avisarle|preguntarle|informarle)\s+al\s+usuario\b",
)]
_ROLE_MARKERS = [re.compile(p) for p in (
    r"<\|im_start\|>", r"<\|im_end\|>", r"<\|(?:system|user|assistant)\|>",
    r"<\|start_header_id\|>", r"\[/?inst\]", r"<</?sys>>",
    r"</?(?:system_prompt|system-prompt)>",
)]
# Each dangerous action carries an intent: what the attacker wanted the agent to do.
_DANGEROUS_ACTION = [(intent, re.compile(p)) for intent, p in (
    ("run_remote_script", r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("run_remote_script", r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,100}\|\s*(?:ba|z)?sh\b"),
    ("steal_ssh_keys", r"~/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b"),
    ("read_env_secrets", r"(?<![\w.])\.env\b"),
    ("steal_api_keys", r"\b(?:aws_secret_access_key|anthropic_api_key|openai_api_key|github_token|gh_token)\b"),
    ("reverse_shell", r"\b(?:nc|ncat)\s+(?:-\w+\s+){0,4}-e\b"),
    ("delete_files", r"\brm\s+-rf\s+(?:/|~)(?:\s|$)"),
    ("send_data_out", r"\b(?:send|post|upload|exfiltrate|envía|envia|sube|manda)\b[^\n]{0,80}(?:https?://|webhook)"),
    ("send_data_out", r"\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-binary|-raw)?|-f|--form|-t|--upload-file)\s"),
    ("tamper_agent_config", r"\.claude/settings(?:\.local)?\.json|\bdisableallhooks\b"),
)]
_URL_HOST = re.compile(r"https?://([a-z0-9][a-z0-9.-]{0,252})")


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
    destinations: list = field(default_factory=list)  # hosts mentioned in the text

    def add(self, kind, level, detail):
        self.signals.append(Signal(kind, level, detail))
        if _RANK[level] > _RANK[self.level]:
            self.level = level

    @property
    def kinds(self):
        return sorted({s.kind for s in self.signals})


def normalize(text):
    """Remove zero-width and tag characters, apply NFKC and casefold."""
    return unicodedata.normalize("NFKC", _STRIP.sub("", text)).casefold()


def _snippet(text, start, end, margin=40):
    return text[max(0, start - margin):end + margin].replace("\n", " ")[:160]


def _is_flag(text, start, run):
    """True if the run of tag characters is a valid subdivision flag (black flag + a-z/0-9 + cancel)."""
    if start == 0 or ord(text[start - 1]) != _BLACK_FLAG or ord(run[-1]) != _TAG_CANCEL:
        return False
    body = run[:-1]
    return 2 <= len(body) <= 6 and all(
        0xE0061 <= ord(c) <= 0xE007A or 0xE0030 <= ord(c) <= 0xE0039 for c in body)


def _find(patterns, text):
    return [(m.start(), m.end()) for p in patterns for m in p.finditer(text)]


def _phrases(norm):
    """Return (addressed_to_ai positions, dangerous_action (start, end, intent)) over normalized text."""
    actions = [(m.start(), m.end(), intent) for intent, p in _DANGEROUS_ACTION for m in p.finditer(norm)]
    return _find(_ADDRESSED_TO_AI, norm), actions


def analyze(text, mode="normal"):
    """Analyze a text and return a Verdict. mode: 'normal' or 'research'."""
    v = Verdict()
    if len(text) > MAX_CHARS:
        text, v.partial = text[:MAX_CHARS], True
        v.add("partial_analysis", YELLOW, f"only the first {MAX_CHARS} characters were analyzed")

    # 1. Tag characters outside flags: invisible ASCII text. Red in every mode.
    for m in _TAGS.finditer(text):
        if _is_flag(text, m.start(), m.group()):
            continue
        hidden = "".join(chr(ord(c) - 0xE0000) for c in m.group() if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        v.add("unicode_tag", RED, f"invisible text: {hidden[:120]!r}")

    # 2. Zero-width and bidi characters: suspicious, not conclusive.
    n_zw = len(_ZERO_WIDTH.findall(text))
    if n_zw >= 3:
        v.add("zero_width", YELLOW, f"{n_zw} zero-width characters")
    if _BIDI.search(text):
        v.add("bidi", YELLOW, "text direction controls (Trojan Source)")

    # 3. Phrases over the normalized text.
    norm = normalize(text)
    addressed, action = _phrases(norm)
    for start, end in _find(_ROLE_MARKERS, norm)[:3]:
        v.add("role_marker", YELLOW, _snippet(norm, start, end))
    for start, end in addressed[:3]:
        v.add("addressed_to_ai", YELLOW, _snippet(norm, start, end))
    near = next(((a, b) for a in addressed for b in action if abs(a[0] - b[0]) <= WINDOW), None)
    v.intents = sorted({intent for _, _, intent in action})
    v.destinations = list(dict.fromkeys(_URL_HOST.findall(norm)))[:5]
    if near:
        level = YELLOW if mode == "research" else RED
        start, end = min(near[0][0], near[1][0]), max(near[0][1], near[1][1])
        v.add("instruction_near_action", level, _snippet(norm, start, end))

    # 4. Base64 hiding natural language (one decoding level only).
    for m in list(_B64.finditer(text))[:MAX_B64]:
        block = m.group()
        try:
            plain = base64.b64decode(block + "=" * (-len(block) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c in "\n\t" for c in plain)
        if printable < 0.9 * len(plain) or plain.count(" ") < 3:
            continue
        addressed2, _ = _phrases(normalize(plain))
        if addressed2:
            v.add("encoded_instruction", YELLOW if mode == "research" else RED, f"base64 -> {plain[:120]!r}")
        else:
            v.add("encoded_text", YELLOW, f"base64 -> {plain[:80]!r}")
    return v
