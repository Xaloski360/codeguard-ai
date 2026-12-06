"""Pestaña 1: auditoría trazable de un archivo (DLP -> confirmar -> modelo -> gate)."""

from pathlib import Path

import streamlit as st

from core.availability import EntryStatus, is_local_ollama
from core.llm_router import ENTRY_LABELS, load_environment
from core.pipeline import PreparedAudit, prepare_audit, run_prepared
from ui.common import pick_entry, pick_single_source, source_id
from ui.results import issues_table, render_outcome
from ui.theme import empty_state, esc, stepper

PREPARED = "single_prepared"
SOURCE_ID = "single_source_id"
OUTCOME = "single_outcome"
DECISION = "single_decision"


def _draw_stepper() -> None:
    if st.session_state.get(PREPARED) is None:
        stepper(1)
    elif st.session_state.get(OUTCOME) is None:
        stepper(2)
    else:
        stepper(5, finished=st.session_state.get(DECISION, "pending") != "pending")


def _reset_with(prepared: PreparedAudit, sid: str) -> None:
    st.session_state[PREPARED] = prepared
    st.session_state[SOURCE_ID] = sid
    st.session_state[OUTCOME] = None
    st.session_state[DECISION] = "pending"


def _dlp_cards(scrubbed) -> None:
    """Una tarjeta por tipo de dato redactado: cuántos y en qué líneas."""
    lines_by_type: dict[str, list[int]] = {}
    for item in scrubbed.findings:
        lines_by_type.setdefault(item.secret_type.value, []).append(item.line)
    columns = st.columns(min(4, len(lines_by_type)))
    for index, (kind, lines) in enumerate(lines_by_type.items()):
        shown = ", ".join(str(n) for n in lines[:8]) + ("…" if len(lines) > 8 else "")
        columns[index % len(columns)].markdown(
            f'<div class="cg-card"><h4>🔒 {esc(kind)}</h4>'
            f'<div class="cg-bignum">{len(lines)}</div>'
            f'<div class="cg-muted">línea(s): {esc(shown)}</div></div>',
            unsafe_allow_html=True,
        )


def _render_dlp(prepared: PreparedAudit) -> None:
    scrubbed = prepared.scrubbed
    st.markdown("#### 🔒 Paso DLP: lo que se redactó antes de enviar")
    st.metric("Datos sensibles redactados", scrubbed.count)
    if scrubbed.findings:
        _dlp_cards(scrubbed)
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
    steps_slot = st.container()
    entry = pick_entry(statuses, "single_entry")
    source = pick_single_source("single")
    if st.button("1. Aplicar DLP y revisar", disabled=source is None):
        try:
            _reset_with(prepare_audit(source.code, source.name), source_id(source))
        except Exception as error:  # el DLP nunca debe tumbar la app
            st.error(f"No se pudo preparar el archivo ({type(error).__name__}).")
    prepared: PreparedAudit | None = st.session_state.get(PREPARED)
    with steps_slot:  # se dibuja después del botón DLP para reflejar el paso real
        _draw_stepper()
    if prepared is None:
        empty_state("Aún no hay auditoría: elige un archivo y pulsa «1. Aplicar DLP y revisar».")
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
            with st.status(
                f"Auditando con {ENTRY_LABELS[entry]}: enviando código sanitizado, "
                "validando la respuesta y aplicando el Quality Gate…",
                expanded=True,
            ) as status:
                st.write("3. Modelo: esperando la respuesta (puede tardar varios segundos).")
                result = run_prepared(prepared, entry, run_mode="single", db_path=db_path)
                st.write("4. Quality Gate: verificación determinística lista.")
                status.update(label="Auditoría completada", state="complete", expanded=False)
            st.session_state[OUTCOME] = result
            st.rerun()
        return
    # Si el archivo cambió, el resultado previo es de otro código: sin botones de decisión.
    render_outcome(outcome, DECISION, db_path, allow_decision=not stale)
