"""Pestaña 4: gobernanza y telemetría LLMOps leídas de SQLite."""

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from core.batch import list_samples
from core.governance import compute_governance, filter_rows, manual_vs_assisted
from core.telemetry_db import fetch_audits, fetch_baselines, save_manual_baseline

ALL = "Todos"
MODES = (ALL, "single", "batch", "benchmark")
HISTORY_COLUMNS = (
    "id", "timestamp", "file_name", "model_name", "run_mode", "secrets_redacted", "gate_passed",
    "issues_before", "issues_after", "issues_reduced_pct", "anchor_accuracy_pct",
    "estimated_cost_usd", "human_decision", "error",
)  # fmt: skip


def _fmt(value: float | None, suffix: str = "", digits: int = 1) -> str:
    return "no medible" if value is None else f"{round(value, digits)}{suffix}"


def _totals(rows: list[dict]) -> None:
    data = compute_governance(rows)
    cols = st.columns(4)
    cols[0].metric("Auditorías", data["audits"])
    cols[1].metric("Datos sensibles interceptados (1 vez por archivo)", data["secrets_intercepted"])
    cols[2].metric(
        "Costo estimado (tarifa de pago; capa gratuita = $0)",
        _fmt(data["total_cost_usd"], " USD", 4),
    )
    cols[3].metric("Reducción promedio", _fmt(data["avg_reduced_pct"], " %"))
    cols = st.columns(4)
    cols[0].metric("Anclaje promedio", _fmt(data["avg_anchor_pct"], " %"))
    decisions = data["decisions"]
    cols[1].metric("Aceptados", decisions["accepted"])
    cols[2].metric("Rechazados", decisions["rejected"])
    cols[3].metric("Pendientes", decisions["pending"])
    if data["gate_by_model"]:
        frame = pd.DataFrame(data["gate_by_model"])
        st.plotly_chart(
            px.bar(frame, x="model", y="gate_pass_pct", title="Aprobación del gate por modelo (%)")
        )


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
        px.bar(frame, x="file", y="minutos", color="modo", barmode="group",
               title="Manual vs. tiempo de máquina, sin revisión humana (minutos)")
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
    mode = right.selectbox("Modo", MODES, key="gov_mode")
    rows = filter_rows(audits, None if model == ALL else model, None if mode == ALL else mode)
    if not rows:
        st.info("Aún no hay auditorías registradas con estos filtros.")
    else:
        _totals(rows)
        st.markdown("#### Historial")
        frame = pd.DataFrame(rows)[list(HISTORY_COLUMNS)]
        st.dataframe(frame, hide_index=True)
    _baseline_form(db_path)
    _manual_chart(audits, baselines)
