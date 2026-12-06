"""Pestaña 1: auditoría trazable de un archivo (DLP -> confirmar -> modelo -> gate)."""

from pathlib import Path

import pandas as pd
import streamlit as st

from core.availability import EntryStatus, is_local_ollama
from core.llm_router import ENTRY_LABELS, load_environment
from core.pipeline import PreparedAudit, prepare_audit, run_prepared
from ui.common import pick_entry, pick_single_source, source_id
from ui.results import issues_table, render_outcome

PREPARED = "single_prepared"
SOURCE_ID = "single_source_id"
OUTCOME = "single_outcome"
DECISION = "single_decision"


def _reset_with(prepared: PreparedAudit, sid: str) -> None:
    st.session_state[PREPARED] = prepared
    st.session_state[SOURCE_ID] = sid
    st.session_state[OUTCOME] = None
    st.session_state[DECISION] = "pending"


def _render_dlp(prepared: PreparedAudit) -> None:
    scrubbed = prepared.scrubbed
    st.markdown("#### Paso DLP: lo que se redactó antes de enviar")
    st.metric("Datos sensibles redactados", scrubbed.count)
    if scrubbed.findings:
        rows = [{"Línea": f.line, "Tipo": f.secret_type.value} for f in scrubbed.findings]
        st.dataframe(pd.DataFrame(rows), hide_index=True)
        st.caption(
            "Por tipo: " + ", ".join(f"{k}: {v}" for k, v in scrubbed.counts_by_type.items())
        )
    else:
        st.info("No se detectaron datos sensibles.")
    st.caption("Código sanitizado: esto es lo único que se enviaría al modelo.")
    st.code(scrubbed.sanitized_code, language="python", line_numbers=True)
    st.caption(
        f"Análisis local previo: Bandit {prepared.before.bandit_issues} | "
        f"Ruff {prepared.before.ruff_issues}"
    )
    if prepared.before.issues:
        st.dataframe(issues_table(prepared.before), hide_index=True)


def _privacy_note(entry: str | None, statuses: dict[str, EntryStatus]) -> None:
    if entry is None:
        return
    if entry == "ollama" and is_local_ollama(load_environment()):
        st.success("Procesamiento 100 % local: el código no sale de tu equipo.")
    else:
        st.info(f"Se enviará el código sanitizado a {ENTRY_LABELS[entry]} (servicio externo).")


def render(statuses: dict[str, EntryStatus], db_path: Path) -> None:
    st.subheader("Auditoría trazable")
    entry = pick_entry(statuses, "single_entry")
    source = pick_single_source("single")
    if st.button("1. Aplicar DLP y revisar", disabled=source is None):
        try:
            _reset_with(prepare_audit(source.code, source.name), source_id(source))
        except Exception as error:  # el DLP nunca debe tumbar la app
            st.error(f"No se pudo preparar el archivo ({type(error).__name__}).")
    prepared: PreparedAudit | None = st.session_state.get(PREPARED)
    if prepared is None:
        return
    stale = source is None or source_id(source) != st.session_state.get(SOURCE_ID)
    if stale:
        st.warning("Cambió el archivo seleccionado: vuelve a aplicar el DLP.")
    _render_dlp(prepared)
    _privacy_note(entry, statuses)
    outcome = st.session_state.get(OUTCOME)
    if outcome is None:
        # Única llamada al modelo de esta pestaña: solo ocurre al confirmar.
        if st.button("2. Confirmar envío al modelo", type="primary", disabled=stale or not entry):
            with st.spinner("Auditando con el modelo..."):
                result = run_prepared(prepared, entry, run_mode="single", db_path=db_path)
            st.session_state[OUTCOME] = result
            st.rerun()
        return
    # Si el archivo cambió, el resultado previo es de otro código: sin botones de decisión.
    render_outcome(outcome, DECISION, db_path, allow_decision=not stale)
