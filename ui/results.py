"""Presentación del resultado de una auditoría: hallazgos, tabla del gate, diff y reportes."""

import html

import pandas as pd
import streamlit as st

from core.anchoring import AnchoredFinding
from core.pipeline import AuditOutcome
from core.reports import diff_line_counts, report_to_json, report_to_markdown
from core.schemas import StaticMetrics
from core.telemetry_db import set_human_decision
from ui.theme import SEVERITY_COLORS, SEVERITY_ORDER, esc, money, num, render_html

DECISION_LABELS = {"pending": "pendiente", "accepted": "aceptado", "rejected": "rechazado"}
NOT_MEASURABLE = "no medible"


def esc_keep_newlines(value: object) -> str:
    return html.escape("" if value is None else str(value).replace(chr(13), ""), quote=True)


def esc_pre(value: object) -> str:
    """Escapa código para un bloque en una sola línea: los saltos van como &#10; (Markdown-safe)."""
    return esc_keep_newlines(value).replace(chr(10), "&#10;")


def issues_table(metrics: StaticMetrics) -> pd.DataFrame:
    """Herramienta y regla juntas (p. ej. 'Bandit B602'), con su línea."""
    rows = [
        {"Línea": issue.line, "Regla": issue.label, "Mensaje": issue.message}
        for issue in metrics.issues
    ]
    return pd.DataFrame(rows, columns=["Línea", "Regla", "Mensaje"])


def _finding_card(item: AnchoredFinding) -> str:
    finding = item.finding
    color = SEVERITY_COLORS[finding.severity]
    anchor = "línea verificada" if item.anchor_verified else "línea no verificada"
    lines = (
        f"línea {finding.line_start}"
        if finding.line_start == finding.line_end
        else f"líneas {finding.line_start}–{finding.line_end}"
    )
    head = " · ".join(esc(part) for part in (finding.rule_id, lines, anchor))
    rows = (
        ("Dónde", finding.where_exact),
        ("Cómo falla", finding.how_it_fails),
        ("Por qué importa", finding.why_it_matters),
        ("Lección", finding.learning_note),
    )
    definitions = "".join(f"<dt>{label}</dt><dd>{esc(text)}</dd>" for label, text in rows)
    return (
        f'<details class="cg-finding"><summary>'
        f'<span class="cg-dot" style="background:{color}"></span>'
        f'<span class="sev" style="color:{color}">{esc(finding.severity)}</span>'
        f'<span>· {head}</span></summary><div class="body"><dl class="cg-dl">{definitions}</dl>'
        f'<div class="cg-codes"><div><div class="cl">Código señalado</div>'
        f'<div class="cg-pre">{esc_pre(finding.vulnerable_snippet)}</div></div>'
        f'<div><div class="cl">Corrección sugerida</div>'
        f'<div class="cg-pre">{esc_pre(finding.suggested_fix_snippet)}</div></div></div>'
        "</div></details>"
    )


def _verdict(outcome: AuditOutcome) -> None:
    gate = outcome.gate
    css, title = (
        ("ok", "Quality Gate aprobado") if gate.gate_passed else ("bad", "Quality Gate rechazado")
    )
    render_html(
        f"""<div class="cg-verdict {css}"><div class="big">{title}</div>
        <div class="why">{esc(gate.gate_reason)}</div></div>"""
    )
    if outcome.llm.error:
        st.error(outcome.llm.error)
    if outcome.error:
        st.error(outcome.error)
    for warning in outcome.warnings:
        st.warning(warning)


def _measured_after(outcome: AuditOutcome) -> StaticMetrics | None:
    """Métricas del parche solo si su sintaxis es válida; si no, 'después' no es medible."""
    after = outcome.after
    if after is None or outcome.gate.syntax_valid_after is False or not after.syntax_valid:
        return None
    return after


def _after_cell(before: object, after: object, lower_is_better: bool = True) -> str:
    """Celda 'Después': el color va solo en el texto (verde mejora, rojo empeora, gris igual)."""
    if after is None:
        return f'<td class="num na">{NOT_MEASURABLE}</td>'
    if isinstance(after, bool):
        text = "sí" if after else "no"
        css = "na" if after == before else ("good" if after else "bad")
        return f'<td class="num {css}">{text}</td>'
    css = "na"
    if before is not None and after != before:
        css = "good" if (after < before) == lower_is_better else "bad"
    return f'<td class="num {css}">{after}</td>'


def _before_cell(value: object) -> str:
    text = ("sí" if value else "no") if isinstance(value, bool) else str(value)
    return f'<td class="num">{text}</td>'


def _gate_table(outcome: AuditOutcome) -> str:
    gate, before, after = outcome.gate, outcome.before, _measured_after(outcome)
    rows = (
        (
            "Bandit (seguridad)",
            before.bandit_issues,
            None if after is None else after.bandit_issues,
        ),
        ("Ruff (calidad)", before.ruff_issues, None if after is None else after.ruff_issues),
        ("Total de hallazgos", gate.issues_before, gate.issues_after),
    )
    body = "".join(
        f"<tr><td>{label}</td>{_before_cell(b)}{_after_cell(b, a)}</tr>" for label, b, a in rows
    )
    syntax = (
        f"<tr><td>Sintaxis válida</td>{_before_cell(before.syntax_valid)}"
        f"{_after_cell(before.syntax_valid, gate.syntax_valid_after)}</tr>"
    )
    return (
        '<table class="cg-table"><thead><tr><th>Métrica</th><th class="num">Antes</th>'
        f'<th class="num">Después</th></tr></thead><tbody>{body}{syntax}</tbody></table>'
    )


def _telemetry_panel(outcome: AuditOutcome) -> str:
    llm = outcome.llm
    figures = (
        ("Latencia", num(llm.latency_ms or None, 0, " ms")),
        ("Tokens (entrada / salida)", f"{llm.input_tokens} / {llm.output_tokens}"),
        ("Costo estimado", money(llm.estimated_cost_usd)),
        ("Anclaje de líneas", num(outcome.anchor_accuracy_pct, 1, " %")),
    )
    cells = "".join(
        f'<div class="cg-fig"><div class="l">{esc(label)}</div>'
        f'<div class="v">{esc(value)}</div></div>'
        for label, value in figures
    )
    return f'<div class="cg-panel cg-figs two" style="grid-template-columns:1fr 1fr">{cells}</div>'


def _gate_section(outcome: AuditOutcome) -> None:
    st.markdown("#### Antes y después del parche")
    left, right = st.columns([3, 2])
    with left:
        render_html(_gate_table(outcome))
    with right:
        render_html(_telemetry_panel(outcome))
    reduction = num(outcome.gate.issues_reduced_pct, 1, " %")
    st.caption(
        f"Reducción de hallazgos (Bandit + Ruff): {reduction}. "
        "Costo con tarifa de pago; la capa gratuita cuesta US$0."
    )


def _diff_html(diff: str) -> str:
    lines = []
    for line in diff.splitlines():
        if line.startswith(("+++", "---")):
            css = "ctx"
        elif line.startswith("@@"):
            css = "hunk"
        elif line.startswith("+"):
            css = "add"
        elif line.startswith("-"):
            css = "del"
        else:
            css = "ctx"
        lines.append(f'<div class="{css}">{esc_keep_newlines(line) or "&nbsp;"}</div>')
    return '<div class="cg-diff">' + "".join(lines) + "</div>"


def _save_decision(outcome: AuditOutcome, state_key: str, value: str, db_path) -> None:
    error = set_human_decision(outcome.audit_id, value, db_path)
    if error:
        st.error(error)
        return
    st.session_state[state_key] = value
    st.session_state.pop(f"{state_key}_confirm", None)
    st.rerun()


def _decision(outcome: AuditOutcome, state_key: str, db_path, allow: bool = True) -> None:
    current = st.session_state.get(state_key, "pending")
    if current != "pending":
        render_html(
            f'<div class="cg-decided">Decisión registrada: {DECISION_LABELS[current]}</div>'
        )
    if outcome.audit_id is None:
        st.info("La auditoría no se pudo registrar en SQLite; no hay decisión que guardar.")
        return
    if not allow:
        st.info("El archivo cambió: la decisión sobre este resultado ya no está disponible.")
        return
    confirm = f"{state_key}_confirm"
    left, right, _ = st.columns([1, 1, 3])
    for column, label, value, kind in (
        (left, "Aceptar parche", "accepted", "primary"),
        (right, "Rechazar parche", "rejected", "secondary"),
    ):
        chosen = current == value
        suffix = "_on" if chosen else ""
        if column.button(
            label, key=f"{state_key}__btn_{value}{suffix}", type=kind, width="stretch",
        ):  # fmt: skip
            if chosen:
                continue  # ya es la decisión vigente
            if current == "pending":
                _save_decision(outcome, state_key, value, db_path)
            else:  # ya había una decisión: pedir confirmación antes de cambiarla
                st.session_state[confirm] = value
                st.rerun()
    _confirm_change(outcome, state_key, current, db_path)


def _confirm_change(outcome: AuditOutcome, state_key: str, current: str, db_path) -> None:
    confirm = f"{state_key}_confirm"
    target = st.session_state.get(confirm)
    if not target or target == current:
        return
    st.warning(
        f"Ya decidiste «{DECISION_LABELS[current]}». ¿Cambiar la decisión a "
        f"«{DECISION_LABELS[target]}»?"
    )
    yes, no, _ = st.columns([1, 1, 3])
    if yes.button("Sí, cambiar decisión", key=f"{state_key}_confirm_yes"):
        _save_decision(outcome, state_key, target, db_path)
    if no.button("Cancelar", key=f"{state_key}_confirm_no"):
        st.session_state.pop(confirm, None)
        st.rerun()


def _downloads(outcome: AuditOutcome, decision: str) -> None:
    left, right = st.columns(2)
    stem = outcome.file_name.rsplit(".", 1)[0]
    left.download_button(
        "Descargar reporte JSON", report_to_json(outcome, decision),
        file_name=f"{stem}_reporte.json", mime="application/json",
    )  # fmt: skip
    right.download_button(
        "Descargar reporte Markdown", report_to_markdown(outcome, decision),
        file_name=f"{stem}_reporte.md", mime="text/markdown",
    )  # fmt: skip


def render_outcome(
    outcome: AuditOutcome, state_key: str, db_path, allow_decision: bool = True
) -> None:
    """Muestra el resultado completo; no hace llamadas al modelo."""
    st.subheader(f"Resultado: `{outcome.file_name.replace(chr(96), chr(39))}`")
    if outcome.llm.model_name:
        st.caption(f"Modelo: `{outcome.llm.model_name.replace(chr(96), chr(39))}`")
    _verdict(outcome)
    _gate_section(outcome)
    report = outcome.llm.parsed_report
    if report is not None:
        render_html(f"<p><b>Resumen del modelo:</b> {esc(report.summary)}</p>")
    ordered = sorted(outcome.findings, key=lambda i: SEVERITY_ORDER[i.finding.severity])
    st.markdown(f"#### Hallazgos ({len(ordered)})")
    if not ordered:
        st.info("El modelo no reportó hallazgos para este archivo.")
    else:
        render_html("".join(_finding_card(item) for item in ordered))
    diff = outcome.gate.unified_diff
    if diff:
        added, removed = diff_line_counts(diff)
        st.markdown(f"#### Diff del parche: +{added} / -{removed}")
        render_html(_diff_html(diff))
    st.markdown("#### Decisión sobre el parche")
    _decision(outcome, state_key, db_path, allow_decision)
    _downloads(outcome, st.session_state.get(state_key, "pending"))
