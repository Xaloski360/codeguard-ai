"""Piezas compartidas por las pestañas: base de datos, estado de modelos y selección de archivos."""

import hashlib
import os
from pathlib import Path

import streamlit as st

from core.availability import EntryStatus, check_ollama, entry_statuses
from core.batch import SourceFile, decode_source, list_samples, load_sources
from core.llm_router import ENTRIES, ENTRY_LABELS, load_environment
from core.telemetry_db import DEFAULT_DB_PATH

DB_ENV_VARIABLE = "CODEGUARD_DB_PATH"  # permite usar otra base (pruebas, demos)
OLLAMA_CACHE_SECONDS = 15


def get_db_path() -> Path:
    override = os.environ.get(DB_ENV_VARIABLE, "").strip()
    return Path(override) if override else DEFAULT_DB_PATH


@st.cache_data(ttl=OLLAMA_CACHE_SECONDS, show_spinner=False)
def _ollama_online(base_url: str) -> bool:
    return check_ollama({"OLLAMA_BASE_URL": base_url})


def refresh_ollama() -> None:
    _ollama_online.clear()


def get_statuses() -> dict[str, EntryStatus]:
    env = load_environment()
    base_url = env.get("OLLAMA_BASE_URL", "").strip()
    return entry_statuses(env, _ollama_online(base_url))


def entry_option(statuses: dict[str, EntryStatus], entry: str) -> str:
    status = statuses[entry]
    suffix = "" if status.available else " (no disponible)"
    return f"{ENTRY_LABELS[entry]}{suffix}"


def pick_entry(statuses: dict[str, EntryStatus], key: str) -> str | None:
    """Selector de modelo; devuelve None (con aviso) si la entrada elegida no está disponible."""
    entry = st.selectbox(
        "Modelo",
        list(ENTRIES),
        format_func=lambda name: entry_option(statuses, name),
        key=key,
    )
    status = statuses[entry]
    if not status.available:
        st.warning(f"{ENTRY_LABELS[entry]} no está disponible: {status.detail}.")
        return None
    return entry


def source_id(source: SourceFile) -> str:
    digest = hashlib.sha256(source.code.encode("utf-8")).hexdigest()[:12]
    return f"{source.name}:{digest}"


def _uploaded_sources(files: list) -> list[SourceFile]:
    sources: list[SourceFile] = []
    for uploaded in files:
        try:
            sources.append(decode_source(uploaded.name, uploaded.getvalue()))
        except ValueError as error:
            st.warning(f"Se omitió un archivo: {error}")
    return sources


def pick_single_source(key: str) -> SourceFile | None:
    """Un archivo: subido por el usuario o uno de los samples."""
    uploaded = st.file_uploader("Sube un archivo .py", type=["py"], key=f"{key}_upload")
    if uploaded is not None:
        sources = _uploaded_sources([uploaded])
        return sources[0] if sources else None
    samples = list_samples()
    path = st.selectbox(
        "...o elige un ejemplo", samples, format_func=lambda p: p.name, key=f"{key}_sample"
    )
    if path is None:
        return None
    sources, problems = load_sources([path])
    for message in problems:
        st.warning(message)
    return sources[0] if sources else None


def _code_digest(source: SourceFile) -> str:
    normalized = source.code.replace(chr(13) + chr(10), chr(10)).strip()  # CRLF = LF
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def pick_many_sources(key: str) -> list[SourceFile]:
    """Varios archivos: subidos y/o todos los samples, sin repetir contenido idéntico."""
    use_samples = st.checkbox("Usar todos los ejemplos (samples/)", value=True, key=f"{key}_all")
    uploaded = st.file_uploader(
        "Sube archivos .py", type=["py"], accept_multiple_files=True, key=f"{key}_upload"
    )
    candidates = _uploaded_sources(list(uploaded or []))
    if use_samples:
        samples, problems = load_sources(list_samples())
        for message in problems:
            st.warning(message)
        candidates = samples + candidates  # los samples van primero: gana el original
    sources: list[SourceFile] = []
    seen: set[str] = set()
    repeated: list[str] = []
    for source in candidates:
        digest = _code_digest(source)
        if digest in seen:
            repeated.append(source.name)
        else:
            seen.add(digest)
            sources.append(source)
    if repeated:
        st.info(
            "Se omitió contenido repetido (mismo código ya seleccionado): " + ", ".join(repeated)
        )
    st.caption(f"{len(sources)} archivo(s) seleccionados.")
    return sources
