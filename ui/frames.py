"""Tablas, KPIs y gráficos de lotes y benchmark: encabezados en español y formato legible."""

from collections.abc import Mapping, Sequence
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.llm_router import ENTRY_LABELS
from ui.export import ROW_HEADERS
from ui.theme import chart_title, kpi_panel, money, num, style_figure

DETAIL_COLUMNS = (
    "file", "model", "secrets_redacted", "issues_before", "issues_after", "reduced_pct",
    "gate_passed", "gate_reason", "anchor_pct", "latency_ms", "input_tokens", "output_tokens",
    "cost_usd", "json_valid", "error",
)  # fmt: skip
SUMMARY_HEADERS = {
    "entry": "Entrada", "model": "Modelo", "runs": "Archivos",
    "avg_latency_ms": "Latencia prom. (ms)",
    "input_tokens": "Tokens de entrada", "output_tokens": "Tokens de salida",
    "total_cost_usd": "Costo total (USD)", "avg_reduced_pct": "Reducción prom. (%)",
    "gate_pass_pct": "Aprobación del gate (%)", "avg_anchor_pct": "Anclaje prom. (%)",  # nosec B105 (falso positivo: 'pass' de pass-rate, no es una contraseña)
    "json_valid_pct": "JSON válido (%)",
}  # fmt: skip
_PCT = st.column_config.NumberColumn(format="%.1f")
_INT = st.column_config.NumberColumn(format="%d")
_COST = st.column_config.NumberColumn(format="%.4f")


def _mark(value: Any) -> str:
    return "no aplica" if value is None else ("Aprobado" if value else "Rechazado")


def detail_frame(rows: Sequence[Mapping[str, Any]]) -> tuple[pd.DataFrame, dict]:
    """Detalle por archivo con el gate como texto (Aprobado/Rechazado) y formato por columna."""
    frame = pd.DataFrame(rows)[list(DETAIL_COLUMNS)]
    for column in ("gate_passed", "json_valid"):
        frame[column] = frame[column].map(_mark)
    config = {
        ROW_HEADERS[key]: cfg
        for key, cfg in (
            ("reduced_pct", _PCT), ("anchor_pct", _PCT), ("latency_ms", _INT), ("cost_usd", _COST),
        )
    }  # fmt: skip
    return frame.rename(columns=ROW_HEADERS), config


def summary_frame(summary: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    frame = summary.assign(entry=summary["entry"].map(ENTRY_LABELS))
    config = {
        SUMMARY_HEADERS[key]: cfg
        for key, cfg in (
            ("avg_latency_ms", _INT), ("total_cost_usd", _COST), ("avg_reduced_pct", _PCT),
            ("gate_pass_pct", _PCT), ("avg_anchor_pct", _PCT), ("json_valid_pct", _PCT),
        )
    }  # fmt: skip
    return frame.rename(columns=SUMMARY_HEADERS), config


def show_kpis(rows: Sequence[Mapping[str, Any]]) -> None:
    """Archivos, aprobación del gate, reducción promedio y costo estimado."""
    files = len({row["file"] for row in rows})
    gate = sum(bool(row["gate_passed"]) for row in rows) / len(rows) * 100
    reductions = [row["reduced_pct"] for row in rows if row["reduced_pct"] is not None]
    costs = [row["cost_usd"] for row in rows if row["cost_usd"] is not None]
    avg_reduction = sum(reductions) / len(reductions) if reductions else None
    total_cost = sum(costs) if costs else None
    kpi_panel(
        [
            ("Archivos", str(files), f"{len(rows)} auditoría(s) en total"),
            ("Aprobación del gate", num(gate, 1, " %"), "Parches que pasaron el Quality Gate"),
            ("Reducción promedio", num(avg_reduction, 1, " %"), "Bandit + Ruff eliminados"),
            ("Costo estimado", money(total_cost), "Capa gratuita = $0"),
        ]
    )  # fmt: skip


def bar_chart(
    frame: pd.DataFrame,
    x: str,
    y: str,
    title: str,
    y_title: str,
    colors: Mapping[str, str],
    color: str | None = None,
) -> go.Figure:
    """Barras con color fijo por modelo; ``title`` va como subtítulo, no dentro del gráfico."""
    fig = px.bar(
        frame, x=x, y=y, color=color or x, color_discrete_map=dict(colors),
        labels={x: "Modelo", y: y_title},
    )  # fmt: skip
    fig.update_layout(showlegend=color is not None, yaxis_title=y_title, xaxis_title=None)
    fig.layout.meta = title  # lo lee show_chart
    return style_figure(fig)


def show_chart(figure: go.Figure) -> None:
    """Subtítulo de sección + gráfico (el título nunca va dentro del gráfico)."""
    chart_title(str(figure.layout.meta or ""))
    st.plotly_chart(figure, width="stretch")
