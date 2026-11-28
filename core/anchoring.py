"""Anclaje determinístico: comprueba que cada hallazgo del LLM cite líneas reales."""

import re
from dataclasses import dataclass

from core.schemas import AuditReport, LineFinding

# Mismos saltos de línea que usan ast, Bandit y Ruff (str.splitlines corta en más sitios).
_NEWLINE = re.compile(r"\r\n|\r|\n")


@dataclass(frozen=True)
class AnchoredFinding:
    """Hallazgo del LLM más su verificación local (el LLM no puede rellenarla)."""

    finding: LineFinding
    anchor_verified: bool


def _squash(text: str) -> str:
    return "".join(text.split())


def is_anchored(finding: LineFinding, lines: list[str]) -> bool:
    """True si el fragmento, ignorando espacios, está en las líneas que el hallazgo indica."""
    if finding.line_end > len(lines):
        return False
    segment = "".join(lines[finding.line_start - 1 : finding.line_end])
    return _squash(finding.vulnerable_snippet) in _squash(segment)


def anchor_findings(report: AuditReport | None, sanitized_code: str) -> list[AnchoredFinding]:
    if report is None:
        return []
    lines = _NEWLINE.split(sanitized_code.removesuffix("\n"))
    return [AnchoredFinding(item, is_anchored(item, lines)) for item in report.findings]


def anchor_accuracy_pct(anchored: list[AnchoredFinding]) -> float | None:
    """Porcentaje de hallazgos anclados; None si no hay hallazgos que medir."""
    if not anchored:
        return None
    return sum(item.anchor_verified for item in anchored) / len(anchored) * 100
