"""Pestaña 2: auditoría por lotes con un solo modelo."""

from pathlib import Path

import pandas as pd
import streamlit as st

from core.availability import EntryStatus
from core.batch import run_many
from core.reports import outcome_row, rows_to_csv
from ui.common import pick_entry, pick_many_sources

ROWS = "batch_rows"
COLUMNS = {
    "file": "Archivo", "secrets_redacted": "Datos redactados", "issues_before": "Antes",
    "issues_after": "Después", "reduced_pct": "Reducción %", "gate_passed": "Gate aprobado",
    "gate_reason": "Motivo", "anchor_pct": "Anclaje %", "latency_ms": "Latencia ms",
    "cost_usd": "Costo USD", "error": "Error",
}  # fmt: skip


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
        bar = st.progress(0.0, text="Iniciando...")

        def update(done: int, total: int, label: str) -> None:
            bar.progress(done / total, text=f"{done}/{total}: {label}")

        runs = run_many(
            files, [entry], run_mode="batch", pause_seconds=pause, db_path=db_path,
            on_progress=update,
        )  # fmt: skip
        st.session_state[ROWS] = [outcome_row(run.entry, run.outcome) for run in runs]
        bar.empty()
    rows = st.session_state.get(ROWS)
    if not rows:
        return
    frame = pd.DataFrame(rows)[list(COLUMNS)].rename(columns=COLUMNS)
    st.dataframe(frame, hide_index=True)
    st.download_button("Exportar CSV", rows_to_csv(rows), file_name="lote.csv", mime="text/csv")
