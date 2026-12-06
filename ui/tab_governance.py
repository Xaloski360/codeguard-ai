"""Pestaña 4: gobernanza y telemetría LLMOps leídas de SQLite."""

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from core.batch import list_samples
from core.governance import compute_governance, filter_rows, manual_vs_assisted
from ui.common import get_statuses
from ui.frames import bar_chart
from ui.theme import color_map, empty_state, kpi_row, money, num, style_figure
from core.telemetry_db import fetch_audits, fetch_baselines, save_manual_baseline

ALL = "Todos"
MODES = (ALL, "single", "batch", "benchmark")
MODE_LABELS = {ALL: "Todos", "single": "Individual", "batch": "Lote", "benchmark": "Benchmark"}
HISTORY_HEADERS = {
    "id": "ID", "timestamp": "Fecha y hora", "file_name": "Archivo", "model_name": "Modelo",
    "run_mode": "Modo", "secrets_redacted": "Datos redactados", "gate_passed": "Quality Gate",
    "issues_before": "Hallazgos antes", "issues_after": "Hallazgos después",
    "issues_reduced_pct": "Reducción (%)", "anchor_accuracy_pct": "Anclaje (%)",
    "estimated_cost_usd": "Costo estimado (USD)", "human_decision": "Decisión humana",
    "error": "Error",
}  # fmt: skip
HISTORY_COLUMNS = tuple(HISTORY_HEADERS)
DECISION_TEXT = {"pending": "pendiente", "accepted": "aceptado", "rejected": "rechazado"}
SECRETS_HELP = (
    "Cada archivo cuenta una sola vez: en un benchmark el mismo archivo se audita con varios "
    "modelos, así que se toma el mayor conteo entre ellos en vez de sumarlos."
)


def _mark(value: object) -> str:
    return "—" if value is None else ("✅" if value else "❌")


def _history(rows: list[dict]) -> None:
    frame = pd.DataFrame(rows)[list(HISTORY_COLUMNS)]
    single = frame["run_mode"] == "single"
    frame["gate_passed"] = frame["gate_passed"].map(_mark)
    frame["human_decision"] = [
        DECISION_TEXT.get(decision, "—") if is_single else "no aplica"
        for decision, is_single in zip(frame["human_decision"], single, strict=True)
    ]
    frame["run_mode"] = frame["run_mode"].map(lambda m: MODE_LABELS.get(m, m))
    config = {
        HISTORY_HEADERS[key]: cfg
        for key, cfg in (
            ("issues_reduced_pct", st.column_config.NumberColumn(format="%.1f")),
            ("anchor_accuracy_pct", st.column_config.NumberColumn(format="%.1f")),
            ("estimated_cost_usd", st.column_config.NumberColumn(format="%.4f")),
        )
    }  # fmt: skip
    st.dataframe(frame.rename(columns=HISTORY_HEADERS), hide_index=True, column_config=config)


def _model_charts(rows: list[dict], gate_by_model: list[dict]) -> None:
    names = sorted({row["model_name"] for row in rows})
    models = {entry: status.model for entry, status in get_statuses().items()}
    colors = color_map(names, models)
    gate = pd.DataFrame(gate_by_model).rename(columns={"model": "Modelo"})
    frame = pd.DataFrame(rows)
    frame["estimated_cost_usd"] = pd.to_numeric(frame["estimated_cost_usd"])
    per_model = (
        frame.groupby("model_name")
        .agg(costo=("estimated_cost_usd", "sum"), latencia=("latency_ms", "mean"))
        .reset_index()
        .rename(columns={"model_name": "Modelo"})
    )
    figures = [
        bar_chart(gate, "Modelo", "gate_pass_pct", "Aprobación del Quality Gate por modelo",
                  "Porcentaje (%)", colors),
        bar_chart(per_model, "Modelo", "costo", "Costo estimado acumulado por modelo",
                  "Dólares (USD)", colors),
        bar_chart(per_model, "Modelo", "latencia", "Latencia promedio por modelo",
                  "Milisegundos (ms)", colors),
    ]  # fmt: skip
    for column, figure in zip(st.columns(len(figures)), figures, strict=True):
        column.plotly_chart(figure, width="stretch")


def _totals(rows: list[dict]) -> None:
    data = compute_governance(rows)
    gate_ok = sum(bool(row["gate_passed"]) for row in rows) / len(rows) * 100
    kpi_row(
        [
            ("Auditorías", str(data["audits"]), "Ejecuciones registradas en SQLite"),
            ("Datos sensibles interceptados (1 vez por archivo)",
             str(data["secrets_intercepted"]), "Redactados por el DLP antes de salir"),
            ("Costo acumulado", money(data["total_cost_usd"]), "Capa gratuita = $0"),
            ("Aprobación del gate", num(gate_ok, 1, " %"), "Parches que pasaron el Quality Gate"),
        ]
    )  # fmt: skip
    st.caption(f"ℹ️ Datos sensibles interceptados: {SECRETS_HELP}")
    # Solo las auditorías individuales tienen botones de decisión; lotes y benchmark: no aplica.
    single = [row for row in rows if row["run_mode"] == "single"]
    decisions = compute_governance(single)["decisions"]
    cols = st.columns(5)
    cols[0].metric("Reducción promedio", num(data["avg_reduced_pct"], 1, " %"))
    cols[1].metric("Anclaje promedio", num(data["avg_anchor_pct"], 1, " %"))
    cols[2].metric("Aceptados", decisions["accepted"])
    cols[3].metric("Rechazados", decisions["rejected"])
    cols[4].metric(
        "Pendientes", decisions["pending"],
        help="Solo auditorías individuales sin decidir; lotes y benchmark no tienen decisión.",
    )  # fmt: skip
    if data["gate_by_model"]:
        _model_charts(rows, data["gate_by_model"])


def _baseline_form(db_path: Path) -> None:
    st.markdown("#### Línea base manual (revisión sin la herramienta)")
    with st.form("baseline_form", clear_on_submit=True):
        file_name = st.selectbox("Archivo", [path.name for path in list_samples()])
        minutes = st.number_input("Minutos de revisión manual", min_value=0.5, value=15.0, step=0.5)
        issues = st.number_input("Hallazgos encontrados a mano", min_value=0, value=0, step=1)
        notes = st.text_input("Notas (opcional)")
        if st.form_submit_button("Guardar línea base"):
            _, error = save_manual_baseline(file_name, minutes, int(issues), notes, db_path)
            if error:
                st.error(error)
            else:
                st.success("Línea base guardada.")


def _manual_chart(audits: list[dict], baselines: list[dict]) -> None:
    comparison = manual_vs_assisted(baselines, audits)
    if not comparison:
        st.info("Registra una línea base manual para comparar tiempos.")
        return
    frame = pd.DataFrame(comparison).melt(
        id_vars="file", value_vars=["manual_minutes", "assisted_minutes"],
        var_name="modo", value_name="minutos",
    )  # fmt: skip
    frame["modo"] = frame["modo"].map(
        {"manual_minutes": "Manual", "assisted_minutes": "Máquina (sin revisión humana)"}
    )
    st.plotly_chart(
        style_figure(
            px.bar(frame, x="file", y="minutos", color="modo", barmode="group",
                   color_discrete_map={"Manual": "#FBBF24",
                                       "Máquina (sin revisión humana)": "#14B8A6"},
                   title="Manual vs. tiempo de máquina, sin revisión humana (minutos)",
                   labels={"file": "Archivo", "minutos": "Minutos", "modo": "Modo"})
        ),
        width="stretch",
    )  # fmt: skip
    counts = ", ".join(f"{c['file']}: {c['assisted_count']}" for c in comparison)
    st.caption(f"Auditorías con gate aprobado promediadas por archivo: {counts}.")


def render(db_path: Path) -> None:
    st.subheader("Gobernanza y telemetría LLMOps")
    audits, error = fetch_audits(db_path)
    baselines, baseline_error = fetch_baselines(db_path)
    for message in (error, baseline_error):
        if message:
            st.warning(message)
    models = sorted({row["model_name"] for row in audits})
    left, right = st.columns(2)
    model = left.selectbox("Modelo", [ALL, *models], key="gov_model")
    mode = right.selectbox("Modo", MODES, format_func=MODE_LABELS.get, key="gov_mode")
    rows = filter_rows(audits, None if model == ALL else model, None if mode == ALL else mode)
    if not rows:
        empty_state("Aún no hay auditorías: ejecuta una en la pestaña Auditoría.")
    else:
        _totals(rows)
        st.markdown("#### Historial")
        _history(rows)
    _baseline_form(db_path)
    _manual_chart(audits, baselines)
