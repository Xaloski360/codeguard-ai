"""CodeGuard AI: interfaz Streamlit (4 pestañas). La lógica vive en core/ y ui/."""

import streamlit as st

from core.availability import EntryStatus, is_local_ollama
from core.llm_router import ENTRY_LABELS, load_environment
from core.reports import DISCLAIMER
from ui import tab_audit, tab_batch, tab_benchmark, tab_governance
from ui.common import get_db_path, get_statuses, refresh_ollama
from ui.theme import ENTRY_COLORS, esc, hero, inject_css, render_html

PROVIDERS = {"gemini": "Google AI Studio", "gemini_alt": "Google AI Studio", "groq": "Groq",
             "ollama": "Ollama"}  # fmt: skip


def _pill(status: EntryStatus) -> str:
    if status.available:
        text = "En línea" if status.entry == "ollama" else "Listo"
        return f'<span class="cg-pill on">● {text}</span>'
    if status.entry == "ollama" and status.model:
        return '<span class="cg-pill down">● Caído</span>'
    return '<span class="cg-pill off">● Sin configurar</span>'


def _sidebar(statuses: dict[str, EntryStatus]) -> None:
    local = is_local_ollama(load_environment())
    with st.sidebar:
        st.markdown("### Modelos")
        for entry, status in statuses.items():
            where = "local" if entry == "ollama" and local else "nube"
            model = esc(status.model) if status.model else "(sin modelo)"
            if status.available:
                detail = ""
            elif status.key_configured is False:
                detail = "Clave configurada: no"
            else:
                detail = esc(status.detail)
            extra = f'<div class="cg-muted">{detail}</div>' if detail else ""
            render_html(
                f"""<div class="cg-model" style="border-left:5px solid {ENTRY_COLORS[entry]}">
                <b>{esc(ENTRY_LABELS[entry])}</b> {_pill(status)}
                <div class="cg-muted">{PROVIDERS[entry]} · {where}</div>
                <div class="cg-muted">Modelo: {model}</div>{extra}</div>"""
            )
        st.button("Revisar Ollama de nuevo", on_click=refresh_ollama)
        st.caption("Las claves se leen del archivo .env; aquí nunca se muestran.")


def main() -> None:
    st.set_page_config(page_title="CodeGuard AI", page_icon="🛡️", layout="wide")
    inject_css()
    hero()
    st.warning(DISCLAIMER)
    statuses = get_statuses()
    _sidebar(statuses)
    db_path = get_db_path()
    audit, batch, benchmark, governance = st.tabs(
        ["Auditoría trazable", "Auditoría por lotes", "Benchmark multi-modelo", "Gobernanza"]
    )
    with audit:
        tab_audit.render(statuses, db_path)
    with batch:
        tab_batch.render(statuses, db_path)
    with benchmark:
        tab_benchmark.render(statuses, db_path)
    with governance:
        tab_governance.render(db_path)


main()
