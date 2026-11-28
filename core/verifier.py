"""Quality Gate determinístico Antes vs. Después (sección 5 del contrato LLM)."""

import difflib

from core.schemas import REDACTION_MARKER_PREFIX, QualityGateResult, StaticMetrics
from core.static_analyzer import analyze_code

REASON_NO_PATCH = "Sin parche: el modelo no entregó un reporte JSON válido"
REASON_EMPTY_PATCH = "El parche está vacío"
REASON_MARKERS = "Parche con marcadores sin reemplazar"
REASON_NO_FINDINGS = "Sin hallazgos previos ni regresiones"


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


def _blocking_reason(patch: str, before: StaticMetrics, after: StaticMetrics) -> str | None:
    """Primer motivo que impide comparar conteos; None si ambos análisis son fiables."""
    if not patch.strip():
        return REASON_EMPTY_PATCH
    if REDACTION_MARKER_PREFIX in patch:
        return REASON_MARKERS
    if not before.syntax_valid:
        return f"El código original tiene un error de sintaxis ({before.syntax_error})"
    if not after.syntax_valid:
        return f"El parche tiene un error de sintaxis ({after.syntax_error})"
    errors = [f"antes: {error}" for error in before.tool_errors]
    errors += [f"después: {error}" for error in after.tool_errors]
    if errors:
        return "Análisis estático incompleto, conteos no fiables. " + " | ".join(errors)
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


def evaluate_quality_gate(
    original_code: str,
    patched_code: str | None,
    before: StaticMetrics | None = None,
    after: StaticMetrics | None = None,
) -> QualityGateResult:
    """Emite el veredicto; calcula las métricas que no se entreguen.

    Llamar con el código **sanitizado** por el DLP: ``unified_diff`` incluye líneas del
    original, y ese resultado se muestra y puede registrarse.

    ``patched_code`` es None cuando el LLM no produjo un reporte válido. Si ``before``
    tiene ``tool_errors``, ``issues_before`` es parcial y ``gate_reason`` lo explica.
    """
    if before is None:
        before = analyze_code(original_code)
    if patched_code is None:
        return QualityGateResult(
            gate_passed=False,
            gate_reason=REASON_NO_PATCH,
            issues_before=before.total_issues,
            security_issues_before=before.security_issues,
        )
    if after is None:
        after = analyze_code(patched_code)
    reason = _blocking_reason(patched_code, before, after)
    passed = False
    if reason is None:
        passed, reason = _compare_counts(before, after)

    measured = _is_measurable(after) and bool(patched_code.strip())
    comparable = measured and _is_measurable(before)
    pct = _reduction_pct(before.total_issues, after.total_issues) if comparable else None
    return QualityGateResult(
        gate_passed=passed,
        gate_reason=reason,
        issues_reduced_pct=pct,
        issues_before=before.total_issues,
        issues_after=after.total_issues if measured else None,
        syntax_valid_after=after.syntax_valid,
        security_issues_before=before.security_issues,
        security_issues_after=after.security_issues if measured else None,
        unified_diff=build_unified_diff(original_code, patched_code),
    )
