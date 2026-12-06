"""Tema visual: paleta, CSS propio, componentes HTML pequeños y plantilla común de Plotly.

Todo texto que viene de un modelo o de un archivo pasa por ``esc`` antes de entrar a HTML.
"""

import html
import re
from pathlib import Path
from collections.abc import Mapping

import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

BG, PANEL, PANEL_2, BORDER = "#0B1220", "#111A2E", "#16223A", "#25324D"
ACCENT, TEXT, MUTED = "#14B8A6", "#E6EDF7", "#9FB0C8"
GOOD, BAD = "#34D399", "#F87171"

SEVERITY_COLORS = {"CRITICAL": "#F87171", "HIGH": "#FB923C", "MEDIUM": "#FBBF24", "LOW": "#60A5FA"}
SEVERITY_LABELS = {"CRITICAL": "CRÍTICA", "HIGH": "ALTA", "MEDIUM": "MEDIA", "LOW": "BAJA"}

# Un color fijo por modelo, igual en todos los gráficos (entrada del router -> color).
ENTRY_COLORS = {
    "gemini": "#60A5FA", "gemini_alt": "#A78BFA", "groq": "#FBBF24", "ollama": "#34D399",
}  # fmt: skip
_FALLBACK = ("#F472B6", "#22D3EE", "#FB7185", "#A3E635")

CSS_PATH = Path(__file__).with_name("style.css")


def esc(value: object) -> str:
    text = html.escape("" if value is None else str(value), quote=True)
    return " ".join(text.replace(chr(13), "").split(chr(10)))


def inject_css() -> None:
    st.markdown(f"<style>{CSS_PATH.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def render_html(markup: str) -> None:
    """HTML en una sola línea lógica para que Markdown no lo trate como bloque de código."""
    st.markdown(re.sub(r"\n\s*", "", markup), unsafe_allow_html=True)


def chip(text: str, accent: bool = False) -> str:
    return f'<span class="cg-chip{" accent" if accent else ""}">{esc(text)}</span>'


def kpi(label: str, value: str, help_text: str = "") -> str:
    hint = f'<div class="h">{esc(help_text)}</div>' if help_text else ""
    return (
        f'<div class="cg-kpi"><div class="l">{esc(label)}</div>'
        f'<div class="v">{esc(value)}</div>{hint}</div>'
    )


def kpi_row(items: list[tuple[str, str, str]]) -> None:
    for column, (label, value, hint) in zip(st.columns(len(items)), items, strict=True):
        column.markdown(kpi(label, value, hint), unsafe_allow_html=True)


def empty_state(message: str) -> None:
    render_html(f'<div class="cg-empty">🛡️ {esc(message)}</div>')


TAGLINE = "Auditoría de código Python con LLMs: segura, determinística y trazable."


def hero() -> None:
    pillars = ("DLP local", "Quality Gate", "Estandarización", "Trazabilidad")
    chips = "".join(chip(p, accent=True) for p in pillars)
    render_html(
        f"""<div class="cg-hero"><div class="cg-hero-top"><div class="cg-shield">🛡️</div><div>
        <p class="cg-title">CodeGuard <span>AI</span></p>
        <p class="cg-sub">{esc(TAGLINE)}</p>
        </div></div><div class="cg-chips">{chips}</div></div>"""
    )


_ES = str.maketrans({",": ".", ".": ","})  # 1,234.5 -> 1.234,5


def money(value: float | None) -> str:
    """Costo con 4 decimales y coma decimal (US$0,0356)."""
    return "no medible" if value is None else "US$" + f"{value:,.4f}".translate(_ES)


def num(value: float | int | None, digits: int = 1, suffix: str = "") -> str:
    if value is None:
        return "no medible"
    return f"{value:,.{digits}f}".translate(_ES) + suffix


# --- Color por modelo -----------------------------------------------------------------------


def entry_for_model(name: str) -> str | None:
    lowered = name.lower()
    if "gemini" in lowered:
        return "gemini_alt" if "lite" in lowered else "gemini"
    if "gpt-oss" in lowered or "llama" in lowered or "groq" in lowered:
        return "groq"
    if "qwen" in lowered or "ollama" in lowered:
        return "ollama"
    return None


def color_map(names: list[str], models: Mapping[str, str] | None = None) -> dict[str, str]:
    """Nombre (entrada, etiqueta o modelo real) -> color fijo. ``models``: entrada -> modelo."""
    by_model = {model: ENTRY_COLORS[entry] for entry, model in (models or {}).items() if model}
    result: dict[str, str] = {}
    spare = iter(_FALLBACK)
    for name in names:
        entry = name if name in ENTRY_COLORS else entry_for_model(name)
        color = by_model.get(name) or (ENTRY_COLORS[entry] if entry else None)
        result[name] = color or next(spare, MUTED)
    return result


# --- Plotly ---------------------------------------------------------------------------------

TEMPLATE = go.layout.Template(
    layout=go.Layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": TEXT, "family": "Inter, Segoe UI, system-ui, sans-serif", "size": 13},
        title={"font": {"size": 16, "color": TEXT}, "x": 0.01},
        xaxis={"gridcolor": BORDER, "linecolor": BORDER, "tickfont": {"color": TEXT},
               "title": {"font": {"color": MUTED}}},
        yaxis={"gridcolor": BORDER, "linecolor": BORDER, "tickfont": {"color": TEXT},
               "title": {"font": {"color": MUTED}}},
        legend={"font": {"color": TEXT}, "bgcolor": "rgba(0,0,0,0)"},
        margin={"l": 50, "r": 20, "t": 55, "b": 50},
        hoverlabel={"bgcolor": PANEL_2, "font": {"color": TEXT}},
    )
)  # fmt: skip
pio.templates["codeguard"] = TEMPLATE


def style_figure(fig: go.Figure) -> go.Figure:
    fig.update_layout(template="codeguard", height=340, showlegend=fig.layout.showlegend)
    return fig


STEPS = ("DLP", "Confirmar envío", "Modelo", "Quality Gate", "Decisión humana")


def stepper(current: int, finished: bool = False) -> None:
    """Flujo 1..5; ``current`` (1-5) se marca; los anteriores quedan 'hechos'."""
    parts = []
    for number, name in enumerate(STEPS, start=1):
        state = "done" if finished or number < current else "current" if number == current else ""
        mark = "✓" if state == "done" else str(number)
        parts.append(f'<div class="cg-step {state}"><span class="n">{mark}</span>{esc(name)}</div>')
    render_html(f'<div class="cg-stepper">{"".join(parts)}</div>')
