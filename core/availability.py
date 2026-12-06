"""Estado de cada entrada del router para la interfaz: ¿hay clave y modelo? ¿Ollama está en línea?

Solo informa si una variable existe; nunca devuelve su valor.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from core.llm_providers import DEFAULT_OLLAMA_URL
from core.llm_router import ENTRIES, ENTRY_LABELS

KEY_VARIABLES = {"gemini": "GEMINI_API_KEY", "groq": "GROQ_API_KEY"}
OLLAMA_CHECK_TIMEOUT = 1.5
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class EntryStatus:
    entry: str
    label: str
    model: str  # nombre del modelo (no es secreto); vacío si no está configurado
    key_configured: bool | None  # None = no aplica (Ollama)
    available: bool
    detail: str  # motivo en español cuando no está disponible


def _setting(env: Mapping[str, str], name: str, default: str = "") -> str:
    return env.get(name, "").strip() or default


def _ollama_root(env: Mapping[str, str]) -> str:
    url = _setting(env, "OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL).rstrip("/")
    return url.removesuffix("/v1")


def is_local_ollama(env: Mapping[str, str]) -> bool:
    """True si OLLAMA_BASE_URL apunta a esta máquina (si no, el código sale por la red)."""
    host = urlparse(_ollama_root(env)).hostname or ""
    return host in _LOCAL_HOSTS


def check_ollama(env: Mapping[str, str], timeout: float = OLLAMA_CHECK_TIMEOUT) -> bool:
    """Chequeo corto de /api/tags; cualquier fallo significa 'apagado'."""
    try:
        response = httpx.get(f"{_ollama_root(env)}/api/tags", timeout=timeout, trust_env=False)
        return response.status_code == 200
    except Exception:  # sin conexión, URL inválida o timeout: se informa "apagado"
        return False


def _status(entry: str, env: Mapping[str, str], ollama_online: bool) -> EntryStatus:
    provider, model_var = ENTRIES[entry]
    model = _setting(env, model_var)
    label = ENTRY_LABELS[entry]
    key_var = KEY_VARIABLES.get(provider)
    key_ok = None if key_var is None else bool(_setting(env, key_var))
    if key_var and not key_ok:
        return EntryStatus(entry, label, model, key_ok, False, f"Falta {key_var} en .env")
    if not model:
        return EntryStatus(entry, label, model, key_ok, False, f"Falta {model_var} en .env")
    if provider == "ollama" and not ollama_online:
        return EntryStatus(entry, label, model, key_ok, False, "Ollama está apagado")
    return EntryStatus(entry, label, model, key_ok, True, "")


def entry_statuses(env: Mapping[str, str], ollama_online: bool) -> dict[str, EntryStatus]:
    return {entry: _status(entry, env, ollama_online) for entry in ENTRIES}
