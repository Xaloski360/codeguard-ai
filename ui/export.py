"""CSV para Excel en español: separador ';', UTF-8 con BOM, decimales y encabezados en español.

Sin Streamlit: lo usan la interfaz y scripts/run_benchmark.py.
"""

import csv
import io
from collections.abc import Mapping, Sequence
from typing import Any

BOM = "﻿"
SEPARATOR = ";"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Encabezados de las filas planas de core.reports.outcome_row / summarize_benchmark.
ROW_HEADERS = {
    "file": "Archivo", "entry": "Entrada", "model": "Modelo", "latency_ms": "Latencia (ms)",
    "input_tokens": "Tokens de entrada", "output_tokens": "Tokens de salida",
    "cost_usd": "Costo estimado (USD)", "secrets_redacted": "Datos redactados",
    "issues_before": "Hallazgos antes", "issues_after": "Hallazgos después",
    "security_before": "Seguridad antes", "security_after": "Seguridad después",
    "reduced_pct": "Reducción (%)", "gate_passed": "Quality Gate", "gate_reason": "Motivo",
    "anchor_pct": "Anclaje (%)", "json_valid": "JSON válido", "error": "Error",
}  # fmt: skip

# Decimales por columna (el resto de los números no lleva decimales de más).
_DIGITS = {"cost_usd": 4, "reduced_pct": 1, "anchor_pct": 1, "latency_ms": 0}


def _cell(key: str, value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Sí" if value else "No"
    if isinstance(value, float):
        digits = _DIGITS.get(key, 1)
        return f"{value:.{digits}f}".replace(".", ",")  # coma decimal para Excel en español
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value  # evita que Excel lo interprete como fórmula
    return value


def excel_csv(
    rows: Sequence[Mapping[str, Any]],
    headers: Mapping[str, str] = ROW_HEADERS,
    columns: Sequence[str] | None = None,
) -> str:
    """Devuelve el texto del CSV (con BOM al inicio) listo para escribir como UTF-8."""
    names = list(columns or (rows[0].keys() if rows else headers.keys()))
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=SEPARATOR, lineterminator="\r\n")
    writer.writerow([headers.get(name, name) for name in names])
    for row in rows:
        writer.writerow([_cell(name, row.get(name)) for name in names])
    return BOM + buffer.getvalue()


def excel_csv_bytes(*args: Any, **kwargs: Any) -> bytes:
    return excel_csv(*args, **kwargs).encode("utf-8")
