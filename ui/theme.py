"""Tema visual corporativo: tokens, CSS propio, componentes HTML pequeños y plantilla de Plotly.

Todo texto que viene de un modelo o de un archivo pasa por ``esc`` antes de entrar a HTML.
"""

import html
import re
from collections.abc import Mapping
from pathlib import Path

import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

# Tokens del deck de defensa (los mismos valores que ui/style.css y .streamlit/config.toml).
PAPER, PANEL, SOFT, BORDER, GRID = "#FAFAF8", "#FFFFFF", "#F1F1EE", "#E1E2E5", "#E1E2E5"
INK, BODY, MUTED, STEEL = "#1E2329", "#4A4F57", "#6B7078", "#55595F"
BRAND_RED = "#C8102E"  # solo marca: barra superior, pestaña activa, paso actual, regla de avisos
FONT = "Open Sans, Arial, sans-serif"

SEVERITY_COLORS = {"CRITICAL": "#9B1C1C", "HIGH": "#B4540A", "MEDIUM": "#8A6A00", "LOW": "#2F5D8A"}
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITY_COLORS)}

# Un color fijo por modelo, igual en todos los gráficos (entrada del router -> color).
ENTRY_COLORS = {
    "gemini": "#2F5D8A", "gemini_alt": "#8DB3D9", "groq": "#B4540A", "ollama": "#1E6B45",
}  # fmt: skip
_FALLBACK = ("#6B7078", "#A9ADB3", "#4A4F57", "#C9CBCE")  # grises: sin rojo de marca

CSS_PATH = Path(__file__).with_name("style.css")


def esc(value: object) -> str:
    text = html.escape("" if value is None else str(value), quote=True)
    return " ".join(text.replace(chr(13), "").split(chr(10)))


def inject_css() -> None:
    st.markdown(f"<style>{CSS_PATH.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def render_html(markup: str) -> None:
    """HTML en una sola línea lógica para que Markdown no lo trate como bloque de código."""
    st.markdown(re.sub(r"\n\s*", "", markup), unsafe_allow_html=True)


def kpi_panel(items: list[tuple[str, str, str]]) -> None:
    """Cifras clave en UN solo panel blanco (etiqueta, valor grande y nota opcional)."""
    cells = "".join(
        f'<div class="cg-fig"><div class="l">{esc(label)}</div><div class="v">{esc(value)}</div>'
        + (f'<div class="h">{esc(hint)}</div>' if hint else "")
        + "</div>"
        for label, value, hint in items
    )
    render_html(f'<div class="cg-panel cg-figs">{cells}</div>')


def empty_state(message: str) -> None:
    render_html(f'<div class="cg-empty">{esc(message)}</div>')


TAGLINE = "Auditoría de código Python con IA, sin que tus secretos salgan de tu equipo."
NOTICE = "El Quality Gate mide errores, no comportamiento: revisa el parche antes de aceptarlo."


def hero() -> None:
    render_html(
        f"""<div class="cg-hero"><p class="cg-title">CodeGuard AI</p>
        <p class="cg-sub">{esc(TAGLINE)}</p></div>
        <div class="cg-notice">{esc(NOTICE)}</div>"""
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

_AXIS = {"gridcolor": GRID, "linecolor": GRID, "zerolinecolor": GRID,
         "tickfont": {"color": BODY}, "title": {"font": {"color": BODY}}}  # fmt: skip
TEMPLATE = go.layout.Template(
    layout=go.Layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": BODY, "family": FONT, "size": 13},
        xaxis=_AXIS,
        yaxis=_AXIS,
        legend={"font": {"color": BODY}, "bgcolor": "rgba(0,0,0,0)", "orientation": "h",
                "y": 1.12, "x": 0},
        margin={"l": 50, "r": 20, "t": 50, "b": 50},
        hoverlabel={"bgcolor": PANEL, "font": {"color": INK, "family": FONT}, "bordercolor": GRID},
    )
)  # fmt: skip
pio.templates["codeguard"] = TEMPLATE


def style_figure(fig: go.Figure) -> go.Figure:
    """Gráfico sin título interno: el título va como subtítulo de sección (``chart_title``)."""
    fig.update_layout(template="codeguard", height=320, title=None)
    return fig


def chart_title(text: str) -> None:
    st.markdown(f"##### {text}")


STEPS = ("DLP", "Confirmar envío", "Modelo", "Quality Gate", "Decisión")


def stepper(current: int, finished: bool = False) -> None:
    """Línea del proceso 1..5: ``current`` (1-5) en rojo de marca; los anteriores, completados."""
    parts = []
    for number, name in enumerate(STEPS, start=1):
        state = "done" if finished or number < current else "current" if number == current else ""
        mark = "✓" if state == "done" else str(number)
        current_attr = ' aria-current="step"' if state == "current" else ""
        parts.append(
            f'<li class="cg-step {state}"{current_attr}>'
            f'<span class="n" aria-hidden="true">{mark}</span><span class="t">{esc(name)}</span>'
            + ('<span class="sr">, completado</span>' if state == "done" else "")
            + "</li>"
        )
    render_html(f'<ol class="cg-stepper" aria-label="Proceso de auditoría">{"".join(parts)}</ol>')
