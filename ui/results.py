"""Presentación del resultado de una auditoría: hallazgos, tablero del gate, diff y reportes."""

import pandas as pd
import streamlit as st

from core.anchoring import AnchoredFinding
from core.pipeline import AuditOutcome
from core.reports import diff_line_counts, report_to_json, report_to_markdown
from core.schemas import StaticMetrics
from core.telemetry_db import set_human_decision
from ui.theme import SEVERITY_COLORS, SEVERITY_LABELS, esc, money, num, render_html

DECISION_LABELS = {"pending": "pendiente", "accepted": "aceptado", "rejected": "rechazado"}
NOT_MEASURABLE = "no medible"


def issues_table(metrics: StaticMetrics) -> pd.DataFrame:
    """Herramienta y regla juntas (p. ej. 'Bandit B602'), con su línea."""
    rows = [
        {"Línea": issue.line, "Regla": issue.label, "Mensaje": issue.message}
        for issue in metrics.issues
    ]
    return pd.DataFrame(rows, columns=["Línea", "Regla", "Mensaje"])


def _finding_card(item: AnchoredFinding) -> None:
    finding = item.finding
    color = SEVERITY_COLORS[finding.severity]
    severity = f"{SEVERITY_LABELS[finding.severity]} · {finding.severity}"
    rules = "".join(
        f'<span class="cg-badge">{esc(part.strip())}</span>' for part in finding.rule_id.split("/")
    )
    anchor = (
        '<span class="cg-badge ok">✔ línea verificada</span>'
        if item.anchor_verified
        else '<span class="cg-badge warn">⚠ línea no verificada</span>'
    )
    with st.container(border=True):
        render_html(
            f"""<div class="cg-finding" style="--sev:{color}"><div class="cg-badges">
            <span class="cg-badge sev">{esc(severity)}</span>
            {rules}{anchor}
            <span class="cg-badge">{esc(finding.category)}</span>
            <span class="cg-badge">líneas {finding.line_start}-{finding.line_end}</span></div>
            <div class="cg-sec">📍 <b>Dónde:</b> {esc(finding.where_exact)}</div>
            <div class="cg-sec">⚠️ <b>Cómo falla:</b> {esc(finding.how_it_fails)}</div>
            <div class="cg-sec">💼 <b>Por qué importa:</b> {esc(finding.why_it_matters)}</div>
            <div class="cg-sec">🎓 <b>Lección:</b> {esc(finding.learning_note)}</div></div>"""
        )
        st.caption("Código señalado")
        st.code(finding.vulnerable_snippet, language="python")
        st.caption("✅ Corrección sugerida")
        st.code(finding.suggested_fix_snippet, language="python")


def _verdict(outcome: AuditOutcome) -> None:
    gate = outcome.gate
    if gate.gate_passed:
        css, title = "ok", "✔ APROBADO"
    else:
        css, title = "bad", "✖ RECHAZADO"
    render_html(
        f"""<div class="cg-verdict {css}"><div class="big">Quality Gate {title}</div>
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


def _delta(before: float | None, after: float | None, digits: int = 0) -> str | None:
    if before is None or after is None:
        return None
    change = after - before
    return f"{change:+.{digits}f}"


def _gate_metrics(outcome: AuditOutcome) -> None:
    gate, before, after = outcome.gate, outcome.before, _measured_after(outcome)
    cols = st.columns(5)
    bandit_after = None if after is None else after.bandit_issues
    ruff_after = None if after is None else after.ruff_issues
    for column, label, b, a in (
        (cols[0], "Bandit", before.bandit_issues, bandit_after),
        (cols[1], "Ruff", before.ruff_issues, ruff_after),
    ):
        column.metric(
            f"{label}: antes → después",
            f"{b} → {NOT_MEASURABLE if a is None else a}",
            delta=_delta(b, a),
            delta_color="inverse",
        )
    syntax_after = gate.syntax_valid_after
    cols[2].metric(
        "Sintaxis válida",
        f"{'sí' if before.syntax_valid else 'no'} → "
        f"{NOT_MEASURABLE if syntax_after is None else ('sí' if syntax_after else 'no')}",
    )
    cols[3].metric(
        "Reducción de hallazgos",
        num(gate.issues_reduced_pct, 1, " %"),
        help="Hallazgos de Bandit + Ruff que desaparecen en el parche.",
    )
    cols[4].metric("Anclaje de líneas", num(outcome.anchor_accuracy_pct, 1, " %"))


def _gate_table(outcome: AuditOutcome) -> None:
    gate, before, after = outcome.gate, outcome.before, _measured_after(outcome)
    rows = [
        (
            "Bandit (seguridad)",
            before.bandit_issues,
            None if after is None else after.bandit_issues,
        ),
        ("Ruff (calidad)", before.ruff_issues, None if after is None else after.ruff_issues),
        ("Total de hallazgos", gate.issues_before, gate.issues_after),
        ("Sintaxis válida", before.syntax_valid, gate.syntax_valid_after),
    ]
    frame = pd.DataFrame([{"Métrica": m, "Antes": a, "Después": d} for m, a, d in rows]).astype(
        object
    )

    def _cell(value: object) -> str:
        if value is None or value != value:
            return NOT_MEASURABLE
        if isinstance(value, bool):
            return "sí" if value else "no"
        return str(value)

    frame = frame.map(_cell)
    st.dataframe(frame, hide_index=True)


def _telemetry(outcome: AuditOutcome) -> None:
    llm = outcome.llm
    cols = st.columns(4)
    cols[0].metric("Latencia", num(llm.latency_ms or None, 0, " ms"))
    cols[1].metric("Tokens (entrada / salida)", f"{llm.input_tokens} / {llm.output_tokens}")
    cols[2].metric(
        "Costo estimado",
        money(llm.estimated_cost_usd),
        help="Tarifa de pago; la capa gratuita cuesta $0.",
    )
    cols[3].metric("Modelo", llm.model_name or "(sin configurar)")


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
        lines.append(f'<div class="{css}">{esc(line) or "&nbsp;"}</div>')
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
    render_html(
        f'<span class="cg-muted">Decisión humana:</span> '
        f'<span class="cg-dec {current}">{esc(DECISION_LABELS[current]).upper()}</span>'
    )
    if outcome.audit_id is None:
        st.info("La auditoría no se pudo registrar en SQLite; no hay decisión que guardar.")
        return
    if not allow:
        st.info("El archivo cambió: la decisión sobre este resultado ya no está disponible.")
        return
    confirm = f"{state_key}_confirm"
    left, right, _ = st.columns([1, 1, 3])
    for column, label, done, value in (
        (left, "Aceptar parche", "✓ Parche aceptado", "accepted"),
        (right, "Rechazar parche", "✓ Parche rechazado", "rejected"),
    ):
        chosen = current == value
        suffix = "_on" if chosen else ""
        if column.button(
            done if chosen else label,
            key=f"{state_key}__btn_{value}{suffix}",
            width="stretch",
        ):
            if chosen:
                continue  # ya es la decisión vigente
            if current == "pending":
                _save_decision(outcome, state_key, value, db_path)
            else:  # ya había una decisión: pedir confirmación antes de cambiarla
                st.session_state[confirm] = value
                st.rerun()
    target = st.session_state.get(confirm)
    if target and target != current:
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
    st.subheader(f"Resultado: {outcome.file_name}")
    _verdict(outcome)
    _gate_metrics(outcome)
    _telemetry(outcome)
    report = outcome.llm.parsed_report
    if report is not None:
        render_html(f'<div class="cg-sec"><b>Resumen del modelo:</b> {esc(report.summary)}</div>')
    st.markdown(f"#### 🔎 Hallazgos del modelo ({len(outcome.findings)})")
    if not outcome.findings:
        st.info("El modelo no reportó hallazgos para este archivo.")
    for item in outcome.findings:
        _finding_card(item)
    st.markdown("#### Quality Gate: Antes vs. Después")
    _gate_table(outcome)
    diff = outcome.gate.unified_diff
    if diff:
        added, removed = diff_line_counts(diff)
        st.markdown(f"#### Diff (código sanitizado vs. parche): +{added} / -{removed}")
        render_html(_diff_html(diff))
    st.markdown("#### Decisión sobre el parche")
    _decision(outcome, state_key, db_path, allow_decision)
    _downloads(outcome, st.session_state.get(state_key, "pending"))
