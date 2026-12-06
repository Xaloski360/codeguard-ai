"""Métricas de gobernanza LLMOps sobre las filas de SQLite (lógica pura, sin Streamlit)."""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

Row = Mapping[str, Any]


def filter_rows(
    rows: Sequence[Row], model: str | None = None, mode: str | None = None
) -> list[Row]:
    """Filtra por nombre de modelo y modo de ejecución (None = todos)."""
    return [
        row
        for row in rows
        if (model is None or row["model_name"] == model)
        and (mode is None or row["run_mode"] == mode)
    ]


def _mean(rows: Sequence[Row], key: str) -> float | None:
    values = [row[key] for row in rows if row.get(key) is not None]
    return sum(values) / len(values) if values else None


def gate_rate_by_model(rows: Sequence[Row]) -> list[dict[str, Any]]:
    groups: dict[str, list[Row]] = defaultdict(list)
    for row in rows:
        groups[row["model_name"]].append(row)
    return [
        {
            "model": model,
            "audits": len(items),
            "gate_pass_pct": sum(bool(r["gate_passed"]) for r in items) / len(items) * 100,
        }
        for model, items in sorted(groups.items())
    ]


def count_secrets_once(rows: Sequence[Row]) -> int:
    """Suma secretos sin repetir: el benchmark audita el mismo archivo con varios modelos."""
    total = sum(r["secrets_redacted"] for r in rows if r["run_mode"] != "benchmark")
    per_file: dict[str, int] = {}
    for row in rows:
        if row["run_mode"] == "benchmark":
            name = row["file_name"]
            per_file[name] = max(per_file.get(name, 0), row["secrets_redacted"])
    return total + sum(per_file.values())


def compute_governance(rows: Sequence[Row]) -> dict[str, Any]:
    """Totales y promedios; lo no medible (NULL) no entra en los promedios."""
    costs = [row["estimated_cost_usd"] for row in rows if row["estimated_cost_usd"] is not None]
    decisions = {"pending": 0, "accepted": 0, "rejected": 0}
    for row in rows:
        decision = row.get("human_decision")
        if decision in decisions:  # valores inesperados (NULL, texto nuevo) no rompen el conteo
            decisions[decision] += 1
    return {
        "audits": len(rows),
        "secrets_intercepted": count_secrets_once(rows),
        "total_cost_usd": sum(costs) if costs else None,
        "avg_reduced_pct": _mean(rows, "issues_reduced_pct"),
        "avg_anchor_pct": _mean(rows, "anchor_accuracy_pct"),
        "gate_by_model": gate_rate_by_model(rows),
        "decisions": decisions,
    }


def manual_vs_assisted(baselines: Sequence[Row], audits: Sequence[Row]) -> list[dict[str, Any]]:
    """Minutos manuales vs. tiempo de máquina (solo auditorías con gate aprobado) por archivo."""
    result = []
    for name in dict.fromkeys(row["file_name"] for row in baselines):
        manual = [row for row in baselines if row["file_name"] == name]
        passed = [r for r in audits if r["file_name"] == name and r["gate_passed"] == 1]
        assisted = _mean(passed, "latency_ms")
        result.append(
            {
                "file": name,
                "manual_minutes": _mean(manual, "minutes_manual"),
                "assisted_minutes": None if assisted is None else assisted / 60000,
                "assisted_count": len(passed),
                "manual_issues": _mean(manual, "issues_found_manual"),
            }
        )
    return result
