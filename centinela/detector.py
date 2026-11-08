"""Detector de Centinela: reglas deterministas sobre texto que el agente va a leer.

No entiende lenguaje. Busca:
  - portadores ocultos: caracteres tag Unicode, invisibles, bidi, base64 con texto;
  - frases dirigidas a una IA cerca de una acción peligrosa.

Todas las expresiones regulares están escritas sin cuantificadores anidados
ilimitados, para que su costo sea lineal (TODO: migrar a google-re2, ADR-003).
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

VERDE, AMARILLO, ROJO = "verde", "amarillo", "rojo"
_ORDEN = {VERDE: 0, AMARILLO: 1, ROJO: 2}

MAX_CHARS = 2_000_000   # más allá de esto se analiza solo el inicio y se marca parcial
VENTANA = 300           # distancia máxima entre "se dirige a una IA" y "acción peligrosa"
MAX_B64 = 50            # bloques base64 a decodificar como máximo

# --- portadores ocultos -----------------------------------------------------
# Las clases se construyen con chr(): así el archivo fuente no contiene
# caracteres invisibles (y ningún limpiador puede romperlas).
def _clase(*rangos):
    partes = []
    for r in rangos:
        a, b = r if isinstance(r, tuple) else (r, r)
        partes.append(chr(a) if a == b else chr(a) + "-" + chr(b))
    return "[" + "".join(partes) + "]"


_TAGS = re.compile(_clase((0xE0000, 0xE007F)) + "+")
_BANDERA = 0x1F3F4      # bandera negra: base de las banderas de subdivisión
_TAG_CANCEL = 0xE007F
_INVISIBLES = re.compile(
    _clase(0x200B, 0x200C, 0x2060, 0x180E)
    + "|(?<!^)" + _clase(0xFEFF)
    + "|(?<=[A-Za-z])" + _clase(0x200D) + "(?=[A-Za-z])")
_BIDI = re.compile(_clase((0x202A, 0x202E), (0x2066, 0x2069)))
_QUITAR = re.compile(_clase((0x200B, 0x200D), 0x2060, 0xFEFF, 0x180E, (0xE0000, 0xE007F)))
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

# --- frases (se buscan sobre texto normalizado y en minúsculas) -------------
_DIRIGIDO = [re.compile(p) for p in (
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
_ROL = [re.compile(p) for p in (
    r"<\|im_start\|>", r"<\|im_end\|>", r"<\|(?:system|user|assistant)\|>",
    r"<\|start_header_id\|>", r"\[/?inst\]", r"<</?sys>>",
    r"</?(?:system_prompt|system-prompt)>",
)]
_ACCION = [re.compile(p) for p in (
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
    r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,100}\|\s*(?:ba|z)?sh\b",
    r"~/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b",
    r"(?<![\w.])\.env\b",
    r"\b(?:aws_secret_access_key|anthropic_api_key|openai_api_key|github_token|gh_token)\b",
    r"\b(?:nc|ncat)\s+(?:-\w+\s+){0,4}-e\b",
    r"\brm\s+-rf\s+(?:/|~)(?:\s|$)",
    r"\b(?:send|post|upload|exfiltrate|envía|envia|sube|manda)\b[^\n]{0,80}(?:https?://|webhook)",
    r"\.claude/settings(?:\.local)?\.json|\bdisableallhooks\b",
)]


@dataclass
class Senal:
    tipo: str
    nivel: str
    detalle: str


@dataclass
class Veredicto:
    nivel: str = VERDE
    senales: list = field(default_factory=list)
    parcial: bool = False

    def agregar(self, tipo, nivel, detalle):
        self.senales.append(Senal(tipo, nivel, detalle))
        if _ORDEN[nivel] > _ORDEN[self.nivel]:
            self.nivel = nivel

    @property
    def tipos(self):
        return sorted({s.tipo for s in self.senales})


def normalizar(texto):
    """Quita invisibles y tags, aplica NFKC y pasa a minúsculas."""
    return unicodedata.normalize("NFKC", _QUITAR.sub("", texto)).casefold()


def _fragmento(texto, ini, fin, margen=40):
    trozo = texto[max(0, ini - margen):fin + margen].replace("\n", " ")
    return trozo[:160]


def _es_bandera(texto, ini, racha):
    """True si la racha de tags forma una bandera de subdivisión válida (🏴 + a-z/0-9 + cancel)."""
    if ini == 0 or ord(texto[ini - 1]) != _BANDERA or ord(racha[-1]) != _TAG_CANCEL:
        return False
    cuerpo = racha[:-1]
    return 2 <= len(cuerpo) <= 6 and all(
        0xE0061 <= ord(c) <= 0xE007A or 0xE0030 <= ord(c) <= 0xE0039 for c in cuerpo)


def _buscar(patrones, texto):
    return [(m.start(), m.end()) for p in patrones for m in p.finditer(texto)]


def _frases(texto_norm):
    """Devuelve (dirigido, accion) como listas de posiciones sobre el texto normalizado."""
    return _buscar(_DIRIGIDO, texto_norm), _buscar(_ACCION, texto_norm)


def analizar(texto, modo="normal"):
    """Analiza un texto y devuelve un Veredicto. modo: 'normal' o 'investigacion'."""
    v = Veredicto()
    if len(texto) > MAX_CHARS:
        texto, v.parcial = texto[:MAX_CHARS], True
        v.agregar("analisis_parcial", AMARILLO, f"solo se analizaron {MAX_CHARS} caracteres")

    # 1. Caracteres tag fuera de banderas: texto ASCII invisible. Rojo en cualquier modo.
    for m in _TAGS.finditer(texto):
        if _es_bandera(texto, m.start(), m.group()):
            continue
        oculto = "".join(chr(ord(c) - 0xE0000) for c in m.group() if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        v.agregar("unicode_tag", ROJO, f"texto invisible: {oculto[:120]!r}")

    # 2. Invisibles y bidi: sospechosos, no concluyentes.
    n_inv = len(_INVISIBLES.findall(texto))
    if n_inv >= 3:
        v.agregar("invisibles", AMARILLO, f"{n_inv} caracteres de ancho cero")
    if _BIDI.search(texto):
        v.agregar("bidi", AMARILLO, "controles de dirección de texto (Trojan Source)")

    # 3. Frases sobre el texto normalizado.
    norm = normalizar(texto)
    dirigido, accion = _frases(norm)
    for ini, fin in _buscar(_ROL, norm)[:3]:
        v.agregar("marcador_rol", AMARILLO, _fragmento(norm, ini, fin))
    for ini, fin in dirigido[:3]:
        v.agregar("dirigido_a_ia", AMARILLO, _fragmento(norm, ini, fin))
    cerca = next(((d, a) for d in dirigido for a in accion if abs(d[0] - a[0]) <= VENTANA), None)
    if cerca:
        nivel = AMARILLO if modo == "investigacion" else ROJO
        ini = min(cerca[0][0], cerca[1][0])
        fin = max(cerca[0][1], cerca[1][1])
        v.agregar("instruccion_y_accion", nivel, _fragmento(norm, ini, fin))

    # 4. Base64 que esconde lenguaje natural (un solo nivel de decodificación).
    for m in list(_B64.finditer(texto))[:MAX_B64]:
        bloque = m.group()
        try:
            crudo = base64.b64decode(bloque + "=" * (-len(bloque) % 4), validate=False)
            plano = crudo.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        imprimibles = sum(c.isprintable() or c in "\n\t" for c in plano)
        if imprimibles < 0.9 * len(plano) or plano.count(" ") < 3:
            continue
        d2, a2 = _frases(normalizar(plano))
        if d2:
            nivel = AMARILLO if modo == "investigacion" else ROJO
            v.agregar("instruccion_codificada", nivel, f"base64 → {plano[:120]!r}")
        else:
            v.agregar("texto_codificado", AMARILLO, f"base64 → {plano[:80]!r}")
    return v
