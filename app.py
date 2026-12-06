"""CodeGuard AI: interfaz Streamlit (4 pestañas). La lógica vive en core/ y ui/."""

import streamlit as st

from core.reports import DISCLAIMER
from ui import tab_audit, tab_batch, tab_benchmark, tab_governance
from ui.common import get_db_path, get_statuses, refresh_ollama


def _sidebar(statuses: dict) -> None:
    st.sidebar.header("Modelos")
    for status in statuses.values():
        icon = "OK" if status.available else "NO"
        st.sidebar.markdown(f"**{status.label}** [{icon}]")
        if status.key_configured is not None:
            st.sidebar.caption(f"Clave configurada: {'sí' if status.key_configured else 'no'}")
        elif status.entry == "ollama":
            st.sidebar.caption(f"Ollama: {'en línea' if status.available else 'apagado'}")
        if status.model:
            st.sidebar.caption(f"Modelo: {status.model}")
        if not status.available:
            st.sidebar.caption(status.detail)
    st.sidebar.button("Revisar Ollama de nuevo", on_click=refresh_ollama)
    st.sidebar.caption("Las claves se leen del archivo .env; aquí nunca se muestran.")


def main() -> None:
    st.set_page_config(page_title="CodeGuard AI", layout="wide")
    st.title("CodeGuard AI")
    st.caption("Auditoría de código Python con LLMs: segura, determinística y trazable.")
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
