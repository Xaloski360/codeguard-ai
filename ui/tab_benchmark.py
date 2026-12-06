"""Pestaña 3: los mismos archivos contra varios modelos, con tabla y gráficos."""

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from core.availability import EntryStatus
from core.batch import run_many
from core.llm_router import ENTRIES, ENTRY_LABELS
from core.reports import outcome_row, rows_to_csv, summarize_benchmark
from ui.common import pick_many_sources

ROWS = "benchmark_rows"
SINGLE_METRICS = (
    ("avg_latency_ms", "Latencia promedio (ms)"),
    ("total_cost_usd", "Costo estimado USD (tarifa de pago; capa gratuita = $0)"),
    ("avg_reduced_pct", "Reducción de hallazgos (%)"),
    ("gate_pass_pct", "Aprobación del Quality Gate (%)"),
    ("avg_anchor_pct", "Anclaje de líneas (%)"),
    ("json_valid_pct", "JSON válido (%)"),
)


def _charts(summary: pd.DataFrame) -> None:
    summary = summary.assign(model_label=summary["entry"].map(ENTRY_LABELS))
    tokens = summary.melt(
        id_vars="model_label",
        value_vars=["input_tokens", "output_tokens"],
        var_name="tipo",
        value_name="tokens",
    )
    figures = [
        px.bar(tokens, x="model_label", y="tokens", color="tipo", barmode="group",
               title="Tokens de entrada y salida", labels={"model_label": "Modelo"}),
        *(
            px.bar(summary, x="model_label", y=column, title=title,
                   labels={"model_label": "Modelo"})
            for column, title in SINGLE_METRICS
        ),
    ]  # fmt: skip
    for left, right in zip(figures[0::2], figures[1::2], strict=False):
        cols = st.columns(2)
        cols[0].plotly_chart(left)
        cols[1].plotly_chart(right)
    if len(figures) % 2:
        st.plotly_chart(figures[-1])


def render(statuses: dict[str, EntryStatus], db_path: Path) -> None:
    st.subheader("Benchmark multi-modelo")
    available = [name for name in ENTRIES if statuses[name].available]
    for name in ENTRIES:
        if not statuses[name].available:
            st.warning(f"{ENTRY_LABELS[name]} se omitirá: {statuses[name].detail}.")
    chosen = st.multiselect(
        "Modelos a comparar", available, default=available,
        format_func=lambda name: ENTRY_LABELS[name], key="bench_entries",
    )  # fmt: skip
    files = pick_many_sources("bench")
    pause = st.number_input(
        "Pausa entre llamadas (segundos)", 0.0, 120.0, 5.0, 1.0, key="bench_pause"
    )
    st.caption("Cada archivo pasa por el DLP antes de enviarse a cada modelo.")
    confirmed = st.checkbox("Confirmo el envío de los archivos sanitizados a los modelos elegidos")
    ready = bool(chosen and files and confirmed)
    # Única llamada a modelos de esta pestaña: solo dentro del botón.
    if st.button("Ejecutar benchmark", type="primary", disabled=not ready):
        bar = st.progress(0.0, text="Iniciando...")

        def update(done: int, total: int, label: str) -> None:
            bar.progress(done / total, text=f"{done}/{total}: {label}")

        runs = run_many(
            files, chosen, run_mode="benchmark", pause_seconds=pause, db_path=db_path,
            on_progress=update,
        )  # fmt: skip
        st.session_state[ROWS] = [outcome_row(run.entry, run.outcome) for run in runs]
        bar.empty()
    rows = st.session_state.get(ROWS)
    if not rows:
        return
    summary = pd.DataFrame(summarize_benchmark(rows))
    st.markdown("#### Resumen por modelo")
    st.dataframe(summary, hide_index=True)
    _charts(summary)
    st.markdown("#### Detalle por archivo")
    st.dataframe(pd.DataFrame(rows), hide_index=True)
    st.download_button(
        "Exportar CSV", rows_to_csv(rows), file_name="benchmark.csv", mime="text/csv"
    )
