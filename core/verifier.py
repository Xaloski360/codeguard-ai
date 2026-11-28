"""Quality Gate determinístico Antes vs. Después (sección 5 del contrato LLM)."""

import difflib
import re

from core.conservation import find_lost_functionality
from core.schemas import QualityGateResult, StaticMetrics
from core.static_analyzer import analyze_code

REASON_NO_PATCH = "Sin parche: el modelo no entregó un reporte JSON válido"
REASON_EMPTY_PATCH = "El parche está vacío"
REASON_MARKERS = "Parche con marcadores sin reemplazar"
REASON_NO_FINDINGS = "Sin hallazgos previos ni regresiones"
REASON_LOST_PREFIX = "El parche elimina funcionalidad"

# Cualquier variante que un modelo pueda escribir: [REDACTED_X], <redacted>, REDACTED_X.
_MARKER = re.compile(r"\[REDACTED|<REDACTED|REDACTED_", re.IGNORECASE)


def build_unified_diff(original_code: str, patched_code: str) -> str:
    lines = difflib.unified_diff(
        original_code.splitlines(),
        patched_code.splitlines(),
        fromfile="original.py",
        tofile="corregido.py",
        lineterm="",
    )
    return "\n".join(lines)


def _is_measurable(metrics: StaticMetrics) -> bool:
    return metrics.syntax_valid and not metrics.tool_errors


def _reduction_pct(before: int, after: int) -> float | None:
    if before == 0:
        # Sin base de comparación: solo el caso 0→0 tiene un porcentaje definido.
        return 0.0 if after == 0 else None
    return (before - after) / before * 100


def _syntax_reason(before: StaticMetrics, after: StaticMetrics) -> str | None:
    if not before.syntax_valid:
        return f"El código original tiene un error de sintaxis ({before.syntax_error})"
    if not after.syntax_valid:
        return f"El parche tiene un error de sintaxis ({after.syntax_error})"
    return None


def _blocking_reason(
    original: str, patch: str, before: StaticMetrics, after: StaticMetrics
) -> str | None:
    """Primer motivo que impide comparar conteos; None si se pueden comparar."""
    if not patch.strip():
        return REASON_EMPTY_PATCH
    if _MARKER.search(patch):
        return REASON_MARKERS
    if reason := _syntax_reason(before, after):
        return reason
    errors = [f"antes: {error}" for error in before.tool_errors]
    errors += [f"después: {error}" for error in after.tool_errors]
    if errors:
        return "Análisis estático incompleto, conteos no fiables. " + " | ".join(errors)
    if lost := find_lost_functionality(original, patch):
        return f"{REASON_LOST_PREFIX}: {lost}"
    return None


def _compare_counts(before: StaticMetrics, after: StaticMetrics) -> tuple[bool, str]:
    total_before, total_after = before.total_issues, after.total_issues
    if after.security_issues > before.security_issues:
        return False, (
            "Regresión de seguridad: los hallazgos de Bandit suben de "
            f"{before.security_issues} a {after.security_issues}"
        )
    if total_before == 0 and total_after == 0:
        return True, REASON_NO_FINDINGS
    if total_after >= total_before:
        return False, f"El parche no reduce los hallazgos ({total_before} → {total_after})"
    return True, f"Hallazgos reducidos de {total_before} a {total_after} sin regresiones"


def _result_without_patch(before: StaticMetrics) -> QualityGateResult:
    measured = _is_measurable(before)
    return QualityGateResult(
        gate_passed=False,
        gate_reason=REASON_NO_PATCH,
        issues_before=before.total_issues if measured else None,
        security_issues_before=before.security_issues if measured else None,
    )


def evaluate_quality_gate(
    original_code: str,
    patched_code: str | None,
    before: StaticMetrics | None = None,
    after: StaticMetrics | None = None,
) -> QualityGateResult:
    """Emite el veredicto; calcula las métricas que no se entreguen.

    Llamar con el código **sanitizado** por el DLP: ``unified_diff`` incluye líneas del
    original, y ese resultado se muestra. ``before`` puede venir del análisis local del
    original sin sanitizar, que es el que se cuenta.

    ``patched_code`` es None cuando el LLM no produjo un reporte válido. Las métricas que
    no se pueden medir quedan en None.
    """
    if before is None:
        before = analyze_code(original_code)
    if patched_code is None:
        return _result_without_patch(before)
    if after is None:
        after = analyze_code(patched_code)
    reason = _blocking_reason(original_code, patched_code, before, after)
    passed = False
    if reason is None:
        passed, reason = _compare_counts(before, after)

    had_before = _is_measurable(before)
    has_after = _is_measurable(after) and bool(patched_code.strip())
    comparable = had_before and has_after
    pct = _reduction_pct(before.total_issues, after.total_issues) if comparable else None
    return QualityGateResult(
        gate_passed=passed,
        gate_reason=reason,
        issues_reduced_pct=pct,
        issues_before=before.total_issues if had_before else None,
        issues_after=after.total_issues if has_after else None,
        syntax_valid_after=after.syntax_valid,
        security_issues_before=before.security_issues if had_before else None,
        security_issues_after=after.security_issues if has_after else None,
        unified_diff=build_unified_diff(original_code, patched_code),
    )
