"""Formateo puro (sin Streamlit) de reportes, filas de tabla, CSV y resumen de benchmark.

Los reportes nunca incluyen el código original: solo el sanitizado (diff y hallazgos) y el
parche. Los valores no medibles se dejan en None (JSON null / celda vacía).
"""

import csv
import io
import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from core.pipeline import AuditOutcome
from core.schemas import StaticMetrics
from prompts.audit_prompt import PROMPT_VERSION

DISCLAIMER = "El Quality Gate no verifica comportamiento: revisa el parche antes de aceptarlo."
ROW_COLUMNS = (
    "file", "entry", "model", "latency_ms", "input_tokens", "output_tokens", "cost_usd",
    "secrets_redacted", "issues_before", "issues_after", "security_before", "security_after",
    "reduced_pct", "gate_passed", "gate_reason", "anchor_pct", "json_valid", "error",
)  # fmt: skip
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _metrics_dict(metrics: StaticMetrics | None) -> dict[str, Any] | None:
    if metrics is None:
        return None
    return {
        "syntax_valid": metrics.syntax_valid,
        "bandit": metrics.bandit_issues,
        "ruff": metrics.ruff_issues,
        "tool_errors": list(metrics.tool_errors),
        "issues": [
            {"rule": issue.label, "line": issue.line, "message": issue.message}
            for issue in metrics.issues
        ],
    }


def build_report(outcome: AuditOutcome, human_decision: str = "pending") -> dict[str, Any]:
    """Reporte completo y serializable de una auditoría."""
    llm, gate = outcome.llm, outcome.gate
    report = llm.parsed_report
    return {
        "file": outcome.file_name,
        "prompt_version": PROMPT_VERSION,
        "audit_id": outcome.audit_id,
        "human_decision": human_decision,
        "disclaimer": DISCLAIMER,
        "dlp": {
            "redacted": outcome.scrubbed.count,
            "by_type": outcome.scrubbed.counts_by_type,
            "items": [
                {"line": item.line, "type": item.secret_type.value}
                for item in outcome.scrubbed.findings
            ],
        },
        "llm": {
            "provider": llm.provider,
            "model": llm.model_name,
            "latency_ms": llm.latency_ms,
            "input_tokens": llm.input_tokens,
            "output_tokens": llm.output_tokens,
            "estimated_cost_usd": llm.estimated_cost_usd,
            "json_valid": llm.raw_json_valid,
            "json_cleaned": llm.json_cleaned,
            "retries": llm.retries,
            "error": llm.error,
        },
        "static_before": _metrics_dict(outcome.before),
        "static_after": _metrics_dict(outcome.after),
        "quality_gate": gate.model_dump(),
        "anchor_accuracy_pct": outcome.anchor_accuracy_pct,
        "summary": report.summary if report else None,
        "findings": [
            {**item.finding.model_dump(), "anchor_verified": item.anchor_verified}
            for item in outcome.findings
        ],
        "patched_code": report.full_patched_code if report else None,
        "warnings": list(outcome.warnings),
    }


def report_to_json(outcome: AuditOutcome, human_decision: str = "pending") -> str:
    return json.dumps(build_report(outcome, human_decision), ensure_ascii=False, indent=2)


def _num(value: float | int | None, suffix: str = "", digits: int = 1) -> str:
    if value is None:
        return "no medible"
    return f"{round(value, digits)}{suffix}" if isinstance(value, float) else f"{value}{suffix}"


def _markdown_finding(item: Mapping[str, Any]) -> list[str]:
    anchor = "línea verificada" if item["anchor_verified"] else "línea no verificada"
    return [
        f"### {item['rule_id']} - {item['severity']} ({anchor})",
        f"- **Dónde:** {item['where_exact']}",
        f"- **Cómo falla:** {item['how_it_fails']}",
        f"- **Por qué importa:** {item['why_it_matters']}",
        f"- **Lección:** {item['learning_note']}",
        "",
        "```python",
        item["suggested_fix_snippet"],
        "```",
        "",
    ]


def _markdown_issues(title: str, metrics: Mapping[str, Any] | None) -> list[str]:
    if metrics is None:
        return [f"**{title}:** sin parche que analizar", ""]
    lines = [f"**{title}:** Bandit {metrics['bandit']} | Ruff {metrics['ruff']}"]
    lines += [f"- Línea {i['line']}: {i['rule']} - {i['message']}" for i in metrics["issues"]]
    return [*lines, ""]


def report_to_markdown(outcome: AuditOutcome, human_decision: str = "pending") -> str:
    data = build_report(outcome, human_decision)
    gate, llm = data["quality_gate"], data["llm"]
    verdict = "APROBADO" if gate["gate_passed"] else "RECHAZADO"
    lines = [
        f"# Reporte CodeGuard AI: {data['file']}",
        "",
        f"> {DISCLAIMER}",
        "",
        f"- **Modelo:** {llm['provider']} / {llm['model']} (prompt {data['prompt_version']})",
        f"- **Datos redactados por el DLP:** {data['dlp']['redacted']}",
        f"- **Decisión humana:** {human_decision}",
        "",
        "## Quality Gate",
        f"**{verdict}:** {gate['gate_reason']}",
        f"- Hallazgos: {_num(gate['issues_before'])} -> {_num(gate['issues_after'])}",
        f"- Seguridad: {_num(gate['security_issues_before'])} -> "
        f"{_num(gate['security_issues_after'])}",
        f"- Reducción: {_num(gate['issues_reduced_pct'], ' %')}",
        f"- Anclaje: {_num(data['anchor_accuracy_pct'], ' %')}",
        "",
        *_markdown_issues("Antes", data["static_before"]),
        *_markdown_issues("Después", data["static_after"]),
        "## Telemetría del modelo",
        f"- Latencia: {_num(llm['latency_ms'], ' ms', 0)}",
        f"- Tokens: entrada {llm['input_tokens']} | salida {llm['output_tokens']}",
        "- Costo estimado (tarifa de pago; capa gratuita = $0): "
        f"{_num(llm['estimated_cost_usd'], ' USD', 6)}",
    ]
    if llm["error"]:
        lines.append(f"- Error: {llm['error']}")
    if data["summary"]:
        lines += ["", "## Resumen", data["summary"]]
    lines += ["", f"## Hallazgos ({len(data['findings'])})", ""]
    for item in data["findings"]:
        lines += _markdown_finding(item)
    if data["quality_gate"]["unified_diff"]:
        lines += ["## Diff (sanitizado -> parche)", "", "```diff"]
        lines += [data["quality_gate"]["unified_diff"].rstrip("\n"), "```", ""]
    return "\n".join(lines)


def diff_line_counts(unified_diff: str) -> tuple[int, int]:
    """(líneas agregadas, líneas eliminadas) de un diff unificado."""
    added = removed = 0
    for line in unified_diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed


def outcome_row(entry: str, outcome: AuditOutcome) -> dict[str, Any]:
    """Una fila plana (tabla, CSV, benchmark) por auditoría."""
    llm, gate = outcome.llm, outcome.gate
    billed = llm.input_tokens + llm.output_tokens > 0
    return {
        "file": outcome.file_name,
        "entry": entry,
        "model": llm.model_name,
        "latency_ms": llm.latency_ms if llm.latency_ms > 0 else None,
        "input_tokens": llm.input_tokens if billed else None,
        "output_tokens": llm.output_tokens if billed else None,
        "cost_usd": llm.estimated_cost_usd,
        "secrets_redacted": outcome.scrubbed.count,
        "issues_before": gate.issues_before,
        "issues_after": gate.issues_after,
        "security_before": gate.security_issues_before,
        "security_after": gate.security_issues_after,
        "reduced_pct": gate.issues_reduced_pct,
        "gate_passed": gate.gate_passed,
        "gate_reason": gate.gate_reason,
        "anchor_pct": outcome.anchor_accuracy_pct,
        "json_valid": llm.raw_json_valid,
        "error": outcome.error or llm.error,
    }


def _safe_cell(value: Any) -> Any:
    # Evita que Excel interprete un texto como fórmula al abrir el CSV.
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return "" if value is None else value


def rows_to_csv(rows: Sequence[Mapping[str, Any]], columns: Sequence[str] | None = None) -> str:
    names = list(columns or (rows[0].keys() if rows else ROW_COLUMNS))
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(names)
    for row in rows:
        writer.writerow([_safe_cell(row.get(name)) for name in names])
    return buffer.getvalue()


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _measured(rows: Sequence[Mapping[str, Any]], key: str) -> list[float]:
    return [float(row[key]) for row in rows if row.get(key) is not None]


def _rate(rows: Sequence[Mapping[str, Any]], key: str) -> float:
    return sum(bool(row[key]) for row in rows) / len(rows) * 100


def summarize_benchmark(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Una fila por entrada con promedios (lo no medible no cuenta) y tasas."""
    groups: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[row["entry"]].append(row)
    summary = []
    for entry, items in groups.items():
        costs = _measured(items, "cost_usd")
        summary.append(
            {
                "entry": entry,
                "model": items[-1]["model"],
                "runs": len(items),
                "avg_latency_ms": _mean(_measured(items, "latency_ms")),
                "input_tokens": int(sum(_measured(items, "input_tokens"))),
                "output_tokens": int(sum(_measured(items, "output_tokens"))),
                "total_cost_usd": sum(costs) if costs else None,
                "avg_reduced_pct": _mean(_measured(items, "reduced_pct")),
                "gate_pass_pct": _rate(items, "gate_passed"),
                "avg_anchor_pct": _mean(_measured(items, "anchor_pct")),
                "json_valid_pct": _rate(items, "json_valid"),
            }
        )
    return summary
