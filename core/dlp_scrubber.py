"""Motor DLP 100 % local: enmascara secretos y datos personales antes de salir a la nube.

Es reversible: el mapa marcador -> valor vive solo en memoria (``RedactionVault``),
no se imprime, no se serializa y nunca se envía.

Reglas (los tramos solapados se unen en un solo marcador):

| Regla        | Qué reconoce                                         | Qué redacta              |
|--------------|------------------------------------------------------|--------------------------|
| Prefijo      | AIza, gsk_, sk-, AKIA, ghp_, glpat-, SG., npm_, ...  | La clave                 |
| Bloque       | Llaves privadas PEM y PGP                            | El bloque completo       |
| Nombre       | password, token, secret, db_pass, creds, ...         | El literal asignado      |
| Nombre *_key | encryption_key, jwt_key, ... con valor tipo clave    | El literal asignado      |
| Secuencia    | passwords = [...], auth=("usuario", "clave")         | Cada literal (sin user)  |
| Conexión     | Password=, Pwd=, AccountKey=, Token= en un texto     | El valor                 |
| URL          | esquema://usuario:clave@host                         | La clave o token         |
| Datos        | Correos, IPs privadas, RUT con dígito válido         | El dato                  |
"""

import ipaddress
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum
from itertools import accumulate
from typing import NoReturn

from core.schemas import REDACTION_MARKER_PREFIX


class SecretType(str, Enum):
    """Tipo de dato redactado. El orden define la prioridad cuando dos reglas se solapan."""

    PRIVATE_KEY = "PRIVATE_KEY"
    API_KEY = "API_KEY"
    URL_CREDENTIAL = "URL_CREDENTIAL"
    PASSWORD = "PASSWORD"  # nosec B105  # - nombre de categoría, no una clave
    TOKEN = "TOKEN"  # nosec B105  # - nombre de categoría, no una clave
    SECRET = "SECRET"  # nosec B105  # - nombre de categoría, no una clave
    EMAIL = "EMAIL"
    PRIVATE_IP = "PRIVATE_IP"
    RUT = "RUT"


_PRIORITY = {secret_type: index for index, secret_type in enumerate(SecretType)}
_PII_TYPES = {SecretType.EMAIL, SecretType.PRIVATE_IP, SecretType.RUT}


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    secret_type: SecretType
    quoted: bool = False  # el valor no era texto (un número) y se envuelve en comillas


@dataclass(frozen=True)
class DlpFinding:
    """Hallazgo informable: nunca contiene el valor original."""

    secret_type: SecretType
    marker: str
    line: int


class RedactionVault:
    """Mapa reversible en memoria: texto de reemplazo -> valor original."""

    def __init__(self, entries: dict[str, str]) -> None:
        self._entries = dict(entries)

    def leaks(self, text: str) -> bool:
        """Indica si el texto contiene algún valor original (también escapado con repr)."""
        return any(
            value in text or repr(value)[1:-1] in text for value in self._entries.values()
        )

    def restore(self, text: str) -> str:
        """Reinserta localmente los valores originales en un texto con marcadores."""
        for replacement in sorted(self._entries, key=len, reverse=True):
            text = text.replace(replacement, self._entries[replacement])
        return text

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"RedactionVault({len(self)} valores ocultos)"

    def __reduce__(self) -> NoReturn:
        raise TypeError("El mapa de valores redactados no se puede serializar ni persistir.")


@dataclass(frozen=True)
class ScrubResult:
    """Código sanitizado y hallazgos; ``count`` es el total de redacciones."""

    sanitized_code: str
    findings: tuple[DlpFinding, ...]
    vault: RedactionVault = field(repr=False)

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def counts_by_type(self) -> dict[str, int]:
        return dict(Counter(finding.secret_type.value for finding in self.findings))

    def restore(self, text: str) -> str:
        return self.vault.restore(text)

    def leaks(self, text: str) -> bool:
        return self.vault.leaks(text)


# --- (a) Claves reconocibles por su prefijo (tolerante a largos cortos, "_" y "-") ---
# Tras prefijos ambiguos se exige un dígito o mayúscula para no tocar identificadores.
_PREFIX_PATTERNS = tuple(
    re.compile(r"(?<![A-Za-z0-9])" + pattern)
    for pattern in (
        r"AIza[0-9A-Za-z_\-]{6,}",
        r"gsk_(?=[a-z_\-]*[A-Z0-9])[0-9A-Za-z_\-]{6,}",
        r"sk-(?=[a-z_\-]*[A-Z0-9])[0-9A-Za-z_\-]{8,}",
        r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z_\-]{6,}",
        r"(?:AKIA|ASIA)[0-9A-Z_]{8,}",
        r"(?:gh[pousr]|github_pat)_(?=[a-z_]*[A-Z0-9])[0-9A-Za-z_]{8,}",
        r"xox[abprs]-[0-9A-Za-z_\-]{8,}",
        r"hf_(?=[a-z]*[A-Z0-9])[0-9A-Za-z]{16,}",
        r"eyJ[0-9A-Za-z_\-]{5,}\.[0-9A-Za-z_\-]{5,}\.[0-9A-Za-z_\-]{5,}",
        r"glpat-[0-9A-Za-z_\-]{8,}",
        r"SG\.(?=[a-z_\-]*[A-Z0-9])[0-9A-Za-z_\-]{6,}(?:\.[0-9A-Za-z_\-]+)?",
        r"npm_(?=[a-z]*[A-Z0-9])[0-9A-Za-z]{8,}",
        r"ya29\.[0-9A-Za-z_\-]{8,}",
        r"(?<=hooks\.slack\.com/services/)[0-9A-Za-z_/\-]{8,}",
        # Claves de Google "AQ.": largas en cualquier parte; cortas solo dentro de comillas
        # o tras "=", para no confundir atributos como "AQ.Version2" ni textos como "FAQ.x".
        r"(?<![_.])AQ\.(?=[A-Za-z_\-]*[0-9])[0-9A-Za-z_\-]{30,}",
        r"(?<=[\"'=])AQ\.(?=[a-z_\-]*[A-Z0-9])(?=[A-Za-z_\-]*[0-9])"
        r"[0-9A-Za-z_\-]{6,}(?![\w\-]|[.(\[])",
    )
)
# El largo máximo del bloque evita tiempos cuadráticos ante muchos encabezados sin cierre.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[\s\S]{0,16384}?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
    r"|(?:\r?\n[A-Za-z0-9+/=]+)*)"
)

# --- (b) Secretos reconocidos por el nombre de la variable, clave o argumento ---
_STRING = (
    r"""[rRbBuUfF]{0,2}(?:\"\"\"(?:\\[\s\S]|[^\\])*?\"\"\"|'''(?:\\[\s\S]|[^\\])*?'''"""
    r"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
)
_NAME = r"(?<![\w\-])(?P<name>[^\W\d][\w\-]*)"
_TYPE = r"[\w.]+(?:\[[^\]\n=]*\])?"
# Cubre: x = "v", x: str = "v" (también en parámetros), d["x"] = "v", {"x": "v"},
# f(x="v"), x == "v" y x := "v".
_ASSIGNMENT = re.compile(
    _NAME
    + r"""(?P<keyquote>["']?)\]?[ \t]*"""
    + rf"(?:(?::[ \t]*{_TYPE}(?:[ \t]*\|[ \t]*{_TYPE})*[ \t]*)?(?::=|==|!=|=)|(?P<colon>:))"
    + rf"[ \t]*(?P<paren>\(\s*)?(?P<literal>{_STRING})"
)
# os.getenv("DB_PASSWORD", "valor-por-defecto") y dict.get("token", "v").
_FALLBACK = re.compile(
    r"""(?:getenv|\.get|\.pop|\.setdefault)\(\s*["'](?P<name>[\w\-]+)["']\s*,\s*"""
    rf"(?P<literal>{_STRING})"
)
# passwords = [...], auth=("usuario", "clave")
_SEQUENCE = re.compile(
    _NAME
    + r"""(?P<keyquote>["']?)\]?[ \t]*"""
    + rf"(?:(?::[ \t]*{_TYPE}[ \t]*)?(?:==|!=|=)|(?P<colon>:))"
    + r"[ \t]*(?P<opener>[\[(])"
)
_SEQUENCE_ITEM = re.compile(rf"(?:\s|,|#[^\n]*\n)*(?P<literal>{_STRING})")
_LITERAL = re.compile(_STRING)
# Pares clave=valor de cadenas de conexión (ODBC, Azure) y query strings.
_CONNECTION = re.compile(
    r"(?<![\w\-])(?P<key>Password|Pwd|AccountKey|SharedAccessKey|AccessKey|Token)[ \t]*=[ \t]*"
    r"""(?P<value>\{[^}\n]*\}|[^;&\s='"{]+(?:[ ][^;&\s='"]+)*(?=;)|[^;\s'"][^;\s]*)""",
    re.IGNORECASE,
)
# Valores que son referencias y no secretos: {var}, :param, @param, $VAR, %s, u.token, f(
_REFERENCE = re.compile(
    r"^(?:\{[\w.\[\]!:]*\}.*|%[\w(].*|[A-Za-z_][\w.]*\(.*"
    r"|(?:[:@$]\w+|[A-Za-z_]+(?:\.[A-Za-z_]+)+)[,)]*)$"
)
_CONTINUATION = re.compile(rf"[ \t]*(?:\+[ \t]*)?(?P<literal>{_STRING})")
_CONTINUATION_IN_PAREN = re.compile(rf"\s*(?:\+\s*)?(?P<literal>{_STRING})")
_NUMERIC = re.compile(
    _NAME + r"""["']?\]?[ \t]*(?::[ \t]*int[ \t]*)?=[ \t]*(?P<number>\d{4,})(?![\w.])"""
)

# Palabras exactas: "bypass" o "pass_rate" no calzan.
_CORE_WORDS = frozenset(
    "password passwords passwd passwds pwd pass pw passphrase secret secrets token apikey "
    "apikeys credential credentials cred creds clave contrasena contraseña authorization "
    "secretkey privatekey accesskey".split()
)
_CORE_SUFFIXES = ("password", "passwd", "secret", "token", "apikey")
_KEY_PAIRS = frozenset(
    (first, last)
    for first in ("api", "access", "private", "secret", "auth")
    for last in ("key", "keys")
)
# Palabras finales que no cambian el significado: SECRET_KEY, password_prod, TOKEN_2.
_NEUTRAL_WORDS = frozenset(
    "key value val str string prod prd dev qa test old new default hash plain raw".split()
)
_PASSWORD_WORDS = ("password", "passwd", "pwd", "passphrase", "clave", "contrasena", "contraseña")
_PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|%\([^)]*\)s|%s|(?:\{[^{}]*\})+|[xX*.\-_•]+"
    r"|your[_\- ].*|tu[_\- ].*|none|null|todo|\[REDACTED_.*)$",
    re.IGNORECASE,
)

# --- (c) Credenciales dentro de URLs y (d) datos personales y de red ---
# La clave puede contener "/" o "@": termina en el primer "@" seguido de un host válido.
_HOST = r"""(?:\[[0-9A-Fa-f:.]+\]|(?:[\w.\-]|\{[^{}\s'"]*\}|%s)+)"""
_PORT = r"""(?::(?:\d+|\{[^{}\s'"]*\}|%[sd]))?"""
_URL_CREDENTIAL = re.compile(
    r"""(?<![\w+.\-])[A-Za-z][\w+.\-]{0,30}://(?:[^\s/:@'"\[]{0,256}:"""
    rf"""(?P<password>[^\s'"]{{1,256}}?)@(?={_HOST}{_PORT}(?:[/?#;,'"\s\\)>\]]|$))"""
    r"""|(?P<token>[^\s/:@'"{}]{12,})@)"""
)
# "host:8080/ruta@x" no es una credencial: lo que sigue a ":" es un puerto.
_PORT_AND_PATH = re.compile(r"^\d{1,5}[/?#]")
_EMAIL = re.compile(
    r"(?<![\w.%+\-])[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}(?![\w\-])"
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
)
_RUT = re.compile(
    r"(?<![\w.\-])(?P<body>\d{1,2}\.\d{3}\.\d{3}|\d{7,8})-(?P<dv>[\dkK])(?![\w\-]|\.\d)"
)


def is_valid_rut(body: str, check_digit: str) -> bool:
    """Valida el dígito verificador chileno (módulo 11)."""
    digits = body.replace(".", "")
    if not digits.isdecimal():
        return False
    total = sum(int(digit) * (index % 6 + 2) for index, digit in enumerate(reversed(digits)))
    remainder = 11 - total % 11
    expected = {11: "0", 10: "K"}.get(remainder, str(remainder))
    return check_digit.upper() == expected


def _split_words(name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)
    return [word for word in re.split(r"[_\-]+", spaced.lower()) if word]


def _classify_name(name: str) -> SecretType | None:
    """Indica si un identificador nombra un secreto (``token_count`` no lo hace)."""
    words = _split_words(name)
    if words[-1:] == ["id"] and tuple(words[-3:-1]) in _KEY_PAIRS:
        words.pop()
    while words:
        is_pair = tuple(words[-2:]) in _KEY_PAIRS
        if is_pair or words[-1] in _CORE_WORDS or words[-1].endswith(_CORE_SUFFIXES):
            return _type_for_words(words)
        if words[-1] not in _NEUTRAL_WORDS and not words[-1].isdigit():
            return None
        words.pop()
    return None


def _is_key_name(name: str) -> bool:
    """Nombre terminado en "key" con un calificador (``encryption_key``, ``JWT_KEY``)."""
    words = _split_words(name)
    while words and words[-1] != "key" and (words[-1] in _NEUTRAL_WORDS or words[-1].isdigit()):
        words.pop()
    return len(words) >= 2 and words[-1] == "key"


def _looks_like_key(value: str) -> bool:
    return (
        len(value) >= 16
        and not any(char.isspace() or char in "{:/" for char in value)
        and any(char.isalpha() for char in value)
        and any(char.isdigit() for char in value)
    )


def _type_for_words(words: list[str]) -> SecretType:
    joined = "_".join(words)
    if {"pass", "pw"} & set(words) or any(word in joined for word in _PASSWORD_WORDS):
        return SecretType.PASSWORD
    if "token" in joined:
        return SecretType.TOKEN
    if any(word in joined for word in ("api_key", "apikey", "access_key")):  # incluye plurales
        return SecretType.API_KEY
    return SecretType.SECRET


def _is_real_value(value: str, name: str, is_fstring: bool, is_mapping: bool) -> bool:
    text = value.strip()
    if len(text) < 3 or _PLACEHOLDER.match(text):
        return False
    if is_fstring and "{" in text:
        return False
    # En diccionarios, una frase suele ser un mensaje de UI; tras "=" puede ser una frase clave.
    if is_mapping and text.count(" ") >= 2:
        return False
    return text.lower() != name.lower()  # {"password": "password"} es un mapeo de campos


def _literal_content(literal: str) -> tuple[int, str, bool]:
    """Devuelve (desplazamiento, contenido sin prefijo ni comillas, es f-string)."""
    prefix_length = min(i for i in (literal.find('"'), literal.find("'")) if i >= 0)
    body = literal[prefix_length:]
    quote_length = 3 if body[:3] in ('"""', "'''") else 1
    is_fstring = "f" in literal[:prefix_length].lower()
    return prefix_length + quote_length, body[quote_length:-quote_length], is_fstring


def _literal_span(match: re.Match[str], name: str, secret_type: SecretType) -> _Span | None:
    """Tramo del contenido del literal capturado, si parece un secreto real."""
    is_mapping = bool(match.groupdict().get("colon"))
    offset, value, is_fstring = _literal_content(match.group("literal"))
    if not _is_real_value(value, name, is_fstring, is_mapping):
        return None
    start = match.start("literal") + offset
    return _Span(start, start + len(value), secret_type)


def _spans_for_match(code: str, match: re.Match[str]) -> Iterator[_Span]:
    groups = match.groupdict()
    # "x: ..." sin comillas es una anotación, no una clave de diccionario.
    if groups.get("colon") and not groups.get("keyquote"):
        return
    name = match.group("name")
    secret_type = _classify_name(name)
    needs_key_shape = secret_type is None and _is_key_name(name)
    if needs_key_shape:
        secret_type = SecretType.SECRET
    if secret_type is None:
        return
    follow = _CONTINUATION_IN_PAREN if groups.get("paren") else _CONTINUATION
    current: re.Match[str] | None = match
    while current:  # literales concatenados: "abc" "def" o "abc" + "def"
        span = _literal_span(current, name, secret_type)
        if span and (not needs_key_shape or _looks_like_key(code[span.start : span.end])):
            yield span
        current = follow.match(code, current.end("literal"))


def _assignment_spans(code: str) -> Iterator[_Span]:
    for pattern in (_ASSIGNMENT, _FALLBACK):
        position = 0
        # Se reanuda tras el nombre para no saltar asignaciones anidadas dentro de un texto.
        while match := pattern.search(code, position):
            position = match.end("name")
            yield from _spans_for_match(code, match)


def _sequence_spans(code: str) -> Iterator[_Span]:
    position = 0
    while match := _SEQUENCE.search(code, position):
        position = match.end("name")
        if match.group("colon") and not match.group("keyquote"):
            continue
        name = match.group("name")
        # En auth=("usuario", "clave") el primer elemento es el usuario y se conserva.
        is_auth = _split_words(name)[-1:] == ["auth"] and match.group("opener") == "("
        secret_type = SecretType.PASSWORD if is_auth else _classify_name(name)
        if secret_type is None:
            continue
        end, index = match.end(), 0
        while item := _SEQUENCE_ITEM.match(code, end):
            span = _literal_span(item, name, secret_type)
            if span and not (is_auth and index == 0):
                yield span
            end, index = item.end(), index + 1


def _connection_spans(code: str) -> Iterator[_Span]:
    """Valores secretos dentro de literales como "Server=x;Pwd=valor;"."""
    for literal in _LITERAL.finditer(code):
        offset, content, is_fstring = _literal_content(literal.group())
        for match in _CONNECTION.finditer(content):
            value = match.group("value")
            if content[: match.start()].endswith(("?", "&")):
                value = value.split("&")[0]  # query string: "&" separa parámetros
            if len(value) < 3 or _PLACEHOLDER.match(value) and not value.startswith("{"):
                continue
            if _REFERENCE.match(value) or (is_fstring and "{" in value):
                continue
            start = literal.start() + offset + match.start("value")
            if value.startswith("{") and value.endswith("}"):  # llaves de escape ODBC
                value, start = value[1:-1], start + 1
            secret_type = _classify_name(match.group("key")) or SecretType.SECRET
            yield _Span(start, start + len(value), secret_type)


def _numeric_spans(code: str) -> Iterator[_Span]:
    for match in _NUMERIC.finditer(code):
        if _classify_name(match.group("name")) is SecretType.PASSWORD:
            yield _Span(*match.span("number"), SecretType.PASSWORD, quoted=True)


def _pattern_spans(code: str) -> Iterator[_Span]:
    for match in _PRIVATE_KEY.finditer(code):
        yield _Span(*match.span(), SecretType.PRIVATE_KEY)
    for pattern in _PREFIX_PATTERNS:
        for match in pattern.finditer(code):
            yield _Span(*match.span(), SecretType.API_KEY)
    for match in _URL_CREDENTIAL.finditer(code):
        group = "password" if match.group("password") else "token"
        value = match.group(group)
        if not _PLACEHOLDER.match(value) and not _PORT_AND_PATH.match(value):
            yield _Span(*match.span(group), SecretType.URL_CREDENTIAL)


def _is_private_ip(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address in network for network in _PRIVATE_NETWORKS)


def _pii_spans(code: str, secrets: list[_Span]) -> Iterator[_Span]:
    # En "usuario:clave@host.cl", "clave@host.cl" parece un correo: se conserva el host.
    url_spans = sorted(
        (span.start, span.end)
        for span in secrets
        if span.secret_type is SecretType.URL_CREDENTIAL
    )
    starts = [start for start, _ in url_spans]
    for match in _EMAIL.finditer(code):
        index = bisect_right(starts, match.start())
        if not index or url_spans[index - 1][1] <= match.start():
            yield _Span(*match.span(), SecretType.EMAIL)
    for match in _IPV4.finditer(code):
        if _is_private_ip(match.group()):
            yield _Span(*match.span(), SecretType.PRIVATE_IP)
    for match in _RUT.finditer(code):
        if is_valid_rut(match.group("body"), match.group("dv")):
            yield _Span(*match.span(), SecretType.RUT)


def _is_distinctive(value: str) -> bool:
    # Evita reemplazar en todo el archivo palabras comunes usadas como clave ("password").
    if value.isidentifier():
        return len(value) >= 8 and any(char.isdigit() for char in value)
    return len(value) >= 6


def _repeated_spans(code: str, spans: list[_Span]) -> Iterator[_Span]:
    """Otras apariciones (comentarios, mensajes) de un secreto ya detectado."""
    secrets = {
        code[span.start : span.end]: span.secret_type
        for span in spans
        if not span.quoted and span.secret_type not in _PII_TYPES
    }
    values = sorted(filter(_is_distinctive, secrets), key=len, reverse=True)
    if not values:
        return
    ordered = sorted(spans, key=lambda span: span.start)
    starts = [span.start for span in ordered]
    reach = list(accumulate((span.end for span in ordered), max))
    # Una sola pasada con todos los valores, para no crecer de forma cuadrática.
    pattern = "|".join(map(re.escape, values))
    for match in re.finditer(rf"(?<![A-Za-z0-9])(?:{pattern})(?![A-Za-z0-9])", code):
        index = bisect_right(starts, match.start())
        # Lo ya cubierto por una detección directa conserva su tipo original.
        if not index or reach[index - 1] < match.end():
            yield _Span(*match.span(), secrets[match.group()])


def _merge_spans(spans: list[_Span]) -> list[_Span]:
    """Une los tramos solapados para que ningún fragmento de un secreto sobreviva."""
    merged: list[_Span] = []
    for span in sorted(spans, key=lambda item: (item.start, item.end)):
        if not merged or span.start >= merged[-1].end:
            merged.append(span)
            continue
        last = merged[-1]
        best = min(last, span, key=lambda item: _PRIORITY[item.secret_type])
        merged[-1] = _Span(
            last.start, max(last.end, span.end), best.secret_type, last.quoted and span.quoted
        )
    return merged


class _MarkerFactory:
    """Asigna [REDACTED_TIPO_N]; un mismo valor reutiliza su marcador."""

    def __init__(self, code: str) -> None:
        # Marcadores que ya existían en el código original: sus números se saltan.
        pattern = re.escape(REDACTION_MARKER_PREFIX) + r"[A-Z_]+_\d+\]"
        self._existing = frozenset(re.findall(pattern, code))
        self._numbers: Counter[SecretType] = Counter()
        self._markers: dict[tuple[str, bool], str] = {}

    def get(self, value: str, span: _Span) -> str:
        key = (value, span.quoted)
        if key not in self._markers:
            marker = ""
            while not marker or marker in self._existing:
                self._numbers[span.secret_type] += 1
                number = self._numbers[span.secret_type]
                marker = f"{REDACTION_MARKER_PREFIX}{span.secret_type.value}_{number}]"
            self._markers[key] = marker
        return self._markers[key]


def _apply_redactions(code: str, spans: list[_Span]) -> ScrubResult:
    factory = _MarkerFactory(code)
    pieces: list[str] = []
    findings: list[DlpFinding] = []
    entries: dict[str, str] = {}
    cursor, line = 0, 1
    for span in spans:
        value = code[span.start : span.end]
        marker = factory.get(value, span)
        # Los saltos de línea del valor se conservan para no desplazar la numeración.
        replacement = f'"{marker}"' if span.quoted else marker + "\n" * value.count("\n")
        line += code.count("\n", cursor, span.start)
        findings.append(DlpFinding(span.secret_type, marker, line))
        entries[replacement] = value
        pieces += [code[cursor : span.start], replacement]
        line += value.count("\n")
        cursor = span.end
    pieces.append(code[cursor:])
    return ScrubResult("".join(pieces), tuple(findings), RedactionVault(entries))


def scrub_code(code: str) -> ScrubResult:
    """Enmascara secretos y datos personales; no usa la red ni registra valores."""
    spans = [*_pattern_spans(code), *_assignment_spans(code), *_numeric_spans(code)]
    spans += [*_sequence_spans(code), *_connection_spans(code)]
    spans += list(_repeated_spans(code, spans))
    spans += list(_pii_spans(code, spans))
    return _apply_redactions(code, _merge_spans(spans))
