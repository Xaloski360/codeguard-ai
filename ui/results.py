"""Presentación del resultado de una auditoría: hallazgos, tablero del gate, diff y reportes."""

import pandas as pd
import streamlit as st

from core.anchoring import AnchoredFinding
from core.pipeline import AuditOutcome
from core.reports import diff_line_counts, report_to_json, report_to_markdown
from core.schemas import StaticMetrics
from core.telemetry_db import set_human_decision

SEVERITY_COLORS = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue"}
DECISION_LABELS = {"pending": "pendiente", "accepted": "aceptado", "rejected": "rechazado"}


def _num(value: float | int | None, suffix: str = "") -> str:
    return "no medible" if value is None else f"{round(value, 1)}{suffix}"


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
    title = (
        f"{finding.severity} | {finding.rule_id} | líneas {finding.line_start}-{finding.line_end}"
    )
    with st.expander(title):
        anchor = (
            ":green-background[línea verificada]"
            if item.anchor_verified
            else ":orange-background[línea no verificada]"
        )
        st.markdown(f":{color}-background[{finding.severity}] {anchor} · {finding.category}")
        st.markdown(f"**Dónde:** {finding.where_exact}")
        st.markdown(f"**Cómo falla:** {finding.how_it_fails}")
        st.markdown(f"**Por qué importa:** {finding.why_it_matters}")
        st.markdown(f"**Lección:** {finding.learning_note}")
        st.caption("Código señalado")
        st.code(finding.vulnerable_snippet, language="python")
        st.caption("Corrección sugerida")
        st.code(finding.suggested_fix_snippet, language="python")


def _gate_board(outcome: AuditOutcome) -> None:
    gate, before, after = outcome.gate, outcome.before, outcome.after
    rows = [
        {"Métrica": "Bandit (seguridad)", "Antes": before.bandit_issues,
         "Después": None if after is None else after.bandit_issues},
        {"Métrica": "Ruff (calidad)", "Antes": before.ruff_issues,
         "Después": None if after is None else after.ruff_issues},
        {"Métrica": "Total de hallazgos", "Antes": gate.issues_before,
         "Después": gate.issues_after},
        {"Métrica": "Sintaxis válida", "Antes": before.syntax_valid,
         "Después": gate.syntax_valid_after},
    ]  # fmt: skip
    frame = pd.DataFrame(rows).astype(str).replace({"None": "no medible", "nan": "no medible"})
    st.dataframe(frame, hide_index=True)
    st.metric("Reducción de hallazgos", _num(gate.issues_reduced_pct, " %"))


def _verdict(outcome: AuditOutcome) -> None:
    gate = outcome.gate
    if gate.gate_passed:
        st.success(f"Quality Gate APROBADO: {gate.gate_reason}")
    else:
        st.error(f"Quality Gate RECHAZADO: {gate.gate_reason}")
    if outcome.llm.error:
        st.error(outcome.llm.error)
    for warning in outcome.warnings:
        st.warning(warning)


def _telemetry(outcome: AuditOutcome) -> None:
    llm = outcome.llm
    cols = st.columns(4)
    cols[0].metric("Latencia", _num(llm.latency_ms and round(llm.latency_ms), " ms"))
    cols[1].metric("Tokens (entrada / salida)", f"{llm.input_tokens} / {llm.output_tokens}")
    cols[2].metric(
        "Costo estimado (tarifa de pago; capa gratuita = $0)", _num(llm.estimated_cost_usd, " USD")
    )
    cols[3].metric("Anclaje", _num(outcome.anchor_accuracy_pct, " %"))


def _decision(outcome: AuditOutcome, state_key: str, db_path, allow: bool = True) -> None:
    current = st.session_state.get(state_key, "pending")
    st.markdown(f"**Decisión humana:** {DECISION_LABELS[current]}")
    if outcome.audit_id is None:
        st.info("La auditoría no se pudo registrar en SQLite; no hay decisión que guardar.")
        return
    if not allow:
        st.info("El archivo cambió: la decisión sobre este resultado ya no está disponible.")
        return
    left, right, _ = st.columns([1, 1, 3])
    for column, label, value in (
        (left, "Aceptar parche", "accepted"),
        (right, "Rechazar parche", "rejected"),
    ):
        if column.button(label, key=f"{state_key}_{value}"):
            error = set_human_decision(outcome.audit_id, value, db_path)
            if error:
                st.error(error)
            else:
                st.session_state[state_key] = value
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
    _telemetry(outcome)
    report = outcome.llm.parsed_report
    if report is not None:
        st.markdown(f"**Resumen del modelo:** {report.summary}")
    st.markdown(f"#### Hallazgos del modelo ({len(outcome.findings)})")
    for item in outcome.findings:
        _finding_card(item)
    st.markdown("#### Quality Gate: Antes vs. Después")
    _gate_board(outcome)
    diff = outcome.gate.unified_diff
    if diff:
        added, removed = diff_line_counts(diff)
        st.markdown(f"#### Diff (código sanitizado vs. parche): +{added} / -{removed}")
        st.code(diff, language="diff")
    st.markdown("#### Decisión sobre el parche")
    _decision(outcome, state_key, db_path, allow_decision)
    _downloads(outcome, st.session_state.get(state_key, "pending"))
