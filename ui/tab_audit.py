"""Pestaña 1: auditoría trazable de un archivo (DLP -> confirmar -> modelo -> gate)."""

from pathlib import Path

import streamlit as st

from core.availability import EntryStatus, is_local_ollama
from core.llm_router import ENTRY_LABELS, load_environment
from core.pipeline import PreparedAudit, prepare_audit, run_prepared
from ui.common import pick_entry, pick_single_source, source_id
from ui.results import issues_table, render_outcome
from ui.theme import empty_state, esc, render_html, stepper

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


def _dlp_table(scrubbed) -> str:
    rows = "".join(
        f'<tr><td>{esc(item.secret_type.value)}</td><td class="num">{item.line}</td>'
        f"<td>{esc(item.marker)}</td></tr>"
        for item in sorted(scrubbed.findings, key=lambda i: i.line)
    )
    return (
        '<table class="cg-table"><thead><tr><th>Tipo de dato</th><th class="num">Línea</th>'
        f"<th>Marcador</th></tr></thead><tbody>{rows}</tbody></table>"
    )


def _render_dlp(prepared: PreparedAudit) -> None:
    scrubbed = prepared.scrubbed
    st.markdown("#### Paso DLP: lo que se redactó antes de enviar")
    total, detail = st.columns([1, 3])
    with total:
        render_html(
            f'<div class="cg-bignum">{scrubbed.count}</div>'
            '<div class="cg-bignum-l">datos sensibles redactados</div>'
        )
    with detail:
        if scrubbed.findings:
            render_html(_dlp_table(scrubbed))
        else:
            st.markdown("No se detectaron datos sensibles.")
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
        render_html(
            '<div class="cg-note-ok">Se procesará en tu equipo: el código no sale a internet.</div>'
        )
    else:
        render_html(
            '<div class="cg-note-warn">Se enviará el código sanitizado a '
            f"{esc(ENTRY_LABELS[entry])} (servicio externo).</div>"
        )


def render(statuses: dict[str, EntryStatus], db_path: Path) -> None:
    st.subheader("Auditoría trazable")
    steps_slot = st.container()
    entry = pick_entry(statuses, "single_entry")
    source = pick_single_source("single")
    if st.button("Aplicar DLP y revisar", disabled=source is None):
        try:
            _reset_with(prepare_audit(source.code, source.name), source_id(source))
        except Exception as error:  # el DLP nunca debe tumbar la app
            st.error(f"No se pudo preparar el archivo ({type(error).__name__}).")
    prepared: PreparedAudit | None = st.session_state.get(PREPARED)
    with steps_slot:  # se dibuja después del botón DLP para reflejar el paso real
        _draw_stepper()
    if prepared is None:
        empty_state("Elige un archivo de ejemplo o sube uno tuyo para empezar.")
        return
    stale = source is None or source_id(source) != st.session_state.get(SOURCE_ID)
    if stale:
        st.warning("Cambió el archivo seleccionado: vuelve a aplicar el DLP.")
    _render_dlp(prepared)
    _privacy_note(entry, statuses)
    outcome = st.session_state.get(OUTCOME)
    if outcome is None:
        # Única llamada al modelo de esta pestaña: solo ocurre al confirmar.
        if st.button(
            "Enviar código sanitizado al modelo", type="primary", disabled=stale or not entry
        ):
            with st.status(
                f"Auditando con {ENTRY_LABELS[entry]}: enviando código sanitizado, "
                "validando la respuesta y aplicando el Quality Gate…",
                expanded=True,
            ) as status:
                st.write("Modelo: esperando la respuesta (puede tardar varios segundos).")
                result = run_prepared(prepared, entry, run_mode="single", db_path=db_path)
                st.write("Quality Gate: verificación determinística lista.")
                status.update(label="Auditoría completada", state="complete", expanded=False)
            st.session_state[OUTCOME] = result
            st.rerun()
        return
    # Si el archivo cambió, el resultado previo es de otro código: sin botones de decisión.
    render_outcome(outcome, DECISION, db_path, allow_decision=not stale)
