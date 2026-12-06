"""Pestaña 3: los mismos archivos contra varios modelos, con tabla y gráficos."""

from pathlib import Path

import pandas as pd
import streamlit as st

from core.availability import EntryStatus
from core.batch import run_many
from core.llm_router import ENTRIES, ENTRY_LABELS
from core.reports import outcome_row, summarize_benchmark
from ui.common import pick_many_sources
from ui.export import excel_csv_bytes
from ui.frames import bar_chart, detail_frame, show_kpis, summary_frame
from ui.theme import color_map, empty_state

ROWS = "benchmark_rows"
SINGLE_METRICS = (
    ("avg_latency_ms", "Latencia promedio", "Milisegundos (ms)"),
    ("total_cost_usd", "Costo estimado (tarifa de pago; capa gratuita = $0)", "Dólares (USD)"),
    ("avg_reduced_pct", "Reducción de hallazgos", "Porcentaje (%)"),
    ("gate_pass_pct", "Aprobación del Quality Gate", "Porcentaje (%)"),
    ("avg_anchor_pct", "Anclaje de líneas", "Porcentaje (%)"),
    ("json_valid_pct", "JSON válido", "Porcentaje (%)"),
)


def _charts(summary: pd.DataFrame) -> None:
    summary = summary.assign(model_label=summary["entry"].map(ENTRY_LABELS))
    colors = {ENTRY_LABELS[e]: c for e, c in color_map(list(summary["entry"])).items()}
    tokens = summary.melt(
        id_vars="model_label", value_vars=["input_tokens", "output_tokens"],
        var_name="tipo", value_name="tokens",
    )  # fmt: skip
    tokens["tipo"] = tokens["tipo"].map({"input_tokens": "Entrada", "output_tokens": "Salida"})
    token_fig = bar_chart(
        tokens, "model_label", "tokens", "Tokens de entrada y salida", "Tokens",
        {"Entrada": "#60A5FA", "Salida": "#F472B6"}, color="tipo",
    )  # fmt: skip
    token_fig.update_layout(barmode="group", legend_title_text="Tipo")
    figures = [token_fig]
    for column, title, y_title in SINGLE_METRICS:
        figures.append(bar_chart(summary, "model_label", column, title, y_title, colors))
    for left, right in zip(figures[0::2], figures[1::2], strict=False):
        cols = st.columns(2)
        cols[0].plotly_chart(left, width="stretch")
        cols[1].plotly_chart(right, width="stretch")
    if len(figures) % 2:
        st.plotly_chart(figures[-1], width="stretch")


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
        with st.status(
            f"Comparando {len(chosen)} modelo(s) con {len(files)} archivo(s)…", expanded=True
        ) as status:
            bar = st.progress(0.0, text="Iniciando...")

            def update(done: int, total: int, label: str) -> None:
                bar.progress(done / total, text=f"{done}/{total}: {label}")

            runs = run_many(
                files, chosen, run_mode="benchmark", pause_seconds=pause, db_path=db_path,
                on_progress=update,
            )  # fmt: skip
            status.update(label="Benchmark completado", state="complete", expanded=False)
        st.session_state[ROWS] = [outcome_row(run.entry, run.outcome) for run in runs]
    rows = st.session_state.get(ROWS)
    if not rows:
        empty_state(
            "Aún no hay resultados: elige modelos, confirma el envío y ejecuta el benchmark."
        )
        return
    show_kpis(rows)
    summary = pd.DataFrame(summarize_benchmark(rows))
    st.markdown("#### Resumen por modelo")
    summary_view, summary_config = summary_frame(summary)
    st.dataframe(summary_view, hide_index=True, column_config=summary_config)
    _charts(summary)
    st.markdown("#### Detalle por archivo")
    detail, config = detail_frame(rows)
    st.dataframe(detail, hide_index=True, column_config=config)
    st.download_button(
        "Exportar CSV (Excel)", excel_csv_bytes(rows), file_name="benchmark.csv", mime="text/csv"
    )
