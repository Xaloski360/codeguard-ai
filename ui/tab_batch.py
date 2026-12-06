"""Pestaña 2: auditoría por lotes con un solo modelo."""

from pathlib import Path

import streamlit as st

from core.availability import EntryStatus
from core.batch import run_many
from core.llm_router import ENTRY_LABELS
from core.reports import outcome_row
from ui.common import pick_entry, pick_many_sources
from ui.export import excel_csv_bytes
from ui.frames import detail_frame, show_kpis
from ui.theme import empty_state

ROWS = "batch_rows"


def render(statuses: dict[str, EntryStatus], db_path: Path) -> None:
    st.subheader("Auditoría por lotes")
    entry = pick_entry(statuses, "batch_entry")
    files = pick_many_sources("batch")
    pause = st.number_input(
        "Pausa entre llamadas (segundos)", 0.0, 120.0, 5.0, 1.0, key="batch_pause",
        help="Los límites de las capas gratuitas son bajos; evita errores HTTP 429.",
    )  # fmt: skip
    st.caption("Cada archivo pasa por el DLP automáticamente antes de salir.")
    confirmed = st.checkbox("Confirmo el envío de los archivos sanitizados al modelo elegido")
    ready = bool(entry and files and confirmed)
    # Única llamada al modelo de esta pestaña: solo dentro del botón.
    if st.button("Auditar lote", type="primary", disabled=not ready):
        with st.status(
            f"Auditando {len(files)} archivo(s) con {ENTRY_LABELS[entry]}…", expanded=True
        ) as status:
            bar = st.progress(0.0, text="Iniciando...")

            def update(done: int, total: int, label: str) -> None:
                bar.progress(done / total, text=f"{done}/{total}: {label}")

            runs = run_many(
                files, [entry], run_mode="batch", pause_seconds=pause, db_path=db_path,
                on_progress=update,
            )  # fmt: skip
            status.update(label="Lote completado", state="complete", expanded=False)
        st.session_state[ROWS] = [outcome_row(run.entry, run.outcome) for run in runs]
    rows = st.session_state.get(ROWS)
    if not rows:
        empty_state("Confirma el envío y pulsa «Auditar lote» para ver los resultados.")
        return
    show_kpis(rows)
    frame, config = detail_frame(rows)
    st.dataframe(frame, hide_index=True, column_config=config)
    st.download_button(
        "Exportar CSV (Excel)", excel_csv_bytes(rows), file_name="lote.csv", mime="text/csv"
    )
