"""Tema visual corporativo: tokens, CSS propio, componentes HTML pequeños y plantilla de Plotly.

Todo texto que viene de un modelo o de un archivo pasa por ``esc`` antes de entrar a HTML.
"""

import html
import re
from collections.abc import Mapping
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

# Tokens del deck de defensa. Dos juegos (claro/oscuro) que ui/style.css consume como variables
# CSS ``--cg-*``; los mismos valores base viven en .streamlit/config.toml.
BRAND_RED = "#C8102E"  # solo marca: barra superior, pestaña activa, paso actual, regla de avisos
FONT = "Open Sans, Arial, sans-serif"

LIGHT_TOKENS = {
    "paper": "#FAFAF8", "panel": "#FFFFFF", "soft": "#F1F1EE", "border": "#E1E2E5",
    "node": "#C9CBCE", "ink": "#1E2329", "body": "#4A4F57", "muted": "#6B7078",
    "steel": "#55595F", "inverse": "#FFFFFF", "btn-hover": "#3A4048", "focus": "#2F5D8A",
    "ok-bg": "#E7F3EC", "ok-fg": "#1E6B45", "bad-bg": "#FBEAEA", "bad-fg": "#9B1C1C",
    "warn-bg": "#FFF4D6", "warn-fg": "#7A5A00", "na-bg": "#F1F1EE", "na-fg": "#55595F",
    "diff-add": "#E7F3EC", "diff-del": "#FBEAEA", "ok-dot": "#1E6B45",
    "sev-critical": "#9B1C1C", "sev-high": "#B4540A", "sev-medium": "#8A6A00", "sev-low": "#2F5D8A",
}  # fmt: skip
DARK_TOKENS = {
    "paper": "#1E2329", "panel": "#262B31", "soft": "#2C3138", "border": "#3A3F46",
    "node": "#4A5058", "ink": "#F4F4F2", "body": "#B8BCC2", "muted": "#B8BCC2",
    "steel": "#B8BCC2", "inverse": "#1E2329", "btn-hover": "#DADAD6", "focus": "#8DB3D9",
    "ok-bg": "#1F3A2C", "ok-fg": "#7FD1A3", "bad-bg": "#3D2222", "bad-fg": "#F2A3A3",
    "warn-bg": "#3A3220", "warn-fg": "#F0CF7A", "na-bg": "#2C3138", "na-fg": "#B8BCC2",
    "diff-add": "#1F3A2C", "diff-del": "#3D2222", "ok-dot": "#7FD1A3",
    "sev-critical": "#F2A3A3", "sev-high": "#F5B27A", "sev-medium": "#F0CF7A", "sev-low": "#8DB3D9",
}  # fmt: skip

# Colores como variables CSS: sirven en estilos en línea y cambian solos con el tema.
SEVERITY_COLORS = {
    "CRITICAL": "var(--cg-sev-critical)", "HIGH": "var(--cg-sev-high)",
    "MEDIUM": "var(--cg-sev-medium)", "LOW": "var(--cg-sev-low)",
}  # fmt: skip
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITY_COLORS)}

# Un color fijo por modelo, igual en todos los gráficos y en ambos temas (entrada -> color).
ENTRY_COLORS = {
    "gemini": "#2F5D8A", "gemini_alt": "#8DB3D9", "groq": "#B4540A", "ollama": "#1E6B45",
}  # fmt: skip
_FALLBACK = ("#6B7078", "#A9ADB3", "#4A4F57", "#C9CBCE")  # grises: sin rojo de marca
MUTED = LIGHT_TOKENS["muted"]
# Par de grises para series sin modelo (Entrada/Salida, Manual/Máquina), legible en cada tema.
CSS_PATH = Path(__file__).with_name("style.css")
# Par de grises para series sin modelo (Entrada/Salida, Manual/Máquina): legible en ambos temas.
SERIES_GRAYS = ("#6B7078", "#A9ADB3")


def css_variables() -> str:
    """Variables --cg-* con ``light-dark()``: el navegador elige según el tema activo de Streamlit.

    Streamlit fija ``color-scheme`` en ``.stApp`` al cambiar de tema, así el CSS sigue el menú
    ⋮ → Settings sin depender de ``st.context.theme`` (que llega con retraso).
    """
    pairs = "".join(
        f"--cg-{name}:light-dark({light},{DARK_TOKENS[name]});"
        for name, light in LIGHT_TOKENS.items()
    )
    return f".stApp{{{pairs}--cg-red:{BRAND_RED};}}"


def esc(value: object) -> str:
    text = html.escape("" if value is None else str(value), quote=True)
    return " ".join(text.replace(chr(13), "").split(chr(10)))


def inject_css() -> None:
    css = css_variables() + CSS_PATH.read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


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

# Plantilla neutra; ui/style.css recolorea texto, grilla y etiquetas flotantes según el tema.
TEMPLATE = go.layout.Template(
    layout=go.Layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": LIGHT_TOKENS["body"], "family": FONT, "size": 13},
        legend={"bgcolor": "rgba(0,0,0,0)", "orientation": "h", "y": 1.12, "x": 0},
        margin={"l": 50, "r": 20, "t": 50, "b": 50},
    )
)  # fmt: skip
pio.templates["codeguard"] = TEMPLATE


def style_figure(fig: go.Figure) -> go.Figure:
    """Gráfico sin título interno (va como subtítulo de sección)."""
    fig.update_layout(
        template="codeguard",
        height=320,
        title=None,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def show_plot(figure: go.Figure) -> None:
    # theme=None: la plantilla propia manda; el tema de Streamlit no la pisa.
    st.plotly_chart(figure, width="stretch", theme=None)


# --- Tablas ----------------------------------------------------------------------------------


def data_table(frame: pd.DataFrame, digits: Mapping[str, int] | None = None) -> None:
    """Tabla propia: coma decimal, scroll horizontal visible y colores del tema activo.

    ``digits`` fija los decimales por columna; los enteros y el texto salen tal cual.
    """
    digits = digits or {}
    head = "".join(
        f'<th class="{"num" if _is_number_column(frame[c]) else ""}">{esc(c)}</th>'
        for c in frame.columns
    )
    body = []
    for row in frame.itertuples(index=False):
        cells = []
        for column, value in zip(frame.columns, row, strict=True):
            numeric = _is_number_column(frame[column])
            if pd.isna(value):
                text = "—"
            elif numeric:
                text = num(float(value), digits.get(column, 0))
            else:
                text = esc(value).replace("$", "&#36;")  # '$' abriría LaTeX en Markdown
            cells.append(f'<td class="{"num" if numeric else ""}">{text}</td>')
        body.append(f"<tr>{''.join(cells)}</tr>")
    render_html(
        f'<div class="cg-scroll" tabindex="0" role="region" aria-label="Tabla de resultados">'
        f'<table class="cg-table cg-wide"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


def _is_number_column(series: pd.Series) -> bool:
    return pd.api.types.is_numeric_dtype(series) and not pd.api.types.is_bool_dtype(series)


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
