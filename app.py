"""CodeGuard AI: interfaz Streamlit (4 pestañas). La lógica vive en core/ y ui/."""

import streamlit as st

from core.availability import EntryStatus, is_local_ollama
from core.llm_router import ENTRY_LABELS, load_environment
from ui import tab_audit, tab_batch, tab_benchmark, tab_governance
from ui.common import get_db_path, get_statuses, refresh_ollama
from ui.theme import esc, hero, inject_css, render_html

READY_DOT, OFF_DOT = "var(--cg-ok-dot)", "var(--cg-muted)"  # variables CSS: siguen el tema


def _state(status: EntryStatus) -> str:
    """Estado en texto: Listo, Sin clave, Apagado o Sin modelo."""
    if status.available:
        return "Listo"
    if status.entry == "ollama":
        return "Apagado" if status.model else "Sin modelo"
    return "Sin clave" if status.key_configured is False else "No disponible"


def _sidebar(statuses: dict[str, EntryStatus]) -> None:
    local = is_local_ollama(load_environment())
    with st.sidebar:
        st.markdown("### Modelos disponibles")
        for entry, status in statuses.items():
            where = "local en tu equipo" if entry == "ollama" and local else "nube"
            model = esc(status.model) if status.model else "(sin modelo)"
            detail = "" if status.available else f" · {esc(status.detail)}"
            dot = READY_DOT if status.available else OFF_DOT
            render_html(
                f"""<div class="cg-model"><div class="top">
                <span class="cg-dot" style="background:{dot}"></span>
                <span class="name">{esc(ENTRY_LABELS[entry])}</span>
                <span class="state">{_state(status)}</span></div>
                <div class="sub">{where} · {model}{detail}</div></div>"""
            )
        st.button("Volver a revisar Ollama", on_click=refresh_ollama)
        st.caption("Las claves se leen del archivo .env; aquí nunca se muestran.")


def main() -> None:
    st.set_page_config(page_title="CodeGuard AI", layout="wide")
    inject_css()
    hero()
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
