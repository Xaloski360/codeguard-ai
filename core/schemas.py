"""Contratos de datos de CodeGuard AI (Pydantic v2).

Las descripciones de los campos viajan al LLM dentro del JSON Schema.
Los modelos que genera el LLM no usan ``extra="forbid"`` ni valores por defecto,
porque la API de Gemini restringe esas claves en ``response_schema``.
"""

import ast
from typing import Literal

from pydantic import (
    BaseModel,
    Field,
    ValidationInfo,
    computed_field,
    field_validator,
    model_validator,
)

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Category = Literal["Seguridad", "Calidad", "Mantenibilidad", "Bug Lógico"]
Provider = Literal["gemini", "groq", "ollama", "openai"]
StaticTool = Literal["bandit", "ruff"]

REDACTION_MARKER_PREFIX = "[REDACTED_"


def rule_label(tool: StaticTool, rule_id: str) -> str:
    """Único formato para mostrar una regla: la herramienta delante ("Ruff B006").

    Bandit y Ruff comparten códigos (B006, B101...) con significados distintos.
    """
    return f"{tool.capitalize()} {rule_id}"


def _require_text(value: str, field_name: str | None) -> str:
    # Se valida en Python (sin min_length) para no alterar el JSON Schema del LLM.
    if not value.strip():
        raise ValueError(f"{field_name} no puede estar vacío.")
    return value


def _is_escaped_file(code: str) -> bool:
    """Archivo entregado en una sola línea con "\\n" literales en vez de saltos reales.

    Una línea legítima como ``print("a\\nb")`` se acepta porque es Python válido.
    """
    text = code.strip()
    if "\\n" not in text or "\n" in text or "\r" in text:
        return False
    try:
        return not ast.parse(text).body  # p. ej. todo quedó dentro de un comentario
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return True


class LineFinding(BaseModel):
    """Hallazgo trazable anclado a líneas concretas del código auditado."""

    line_start: int = Field(ge=1, description="Primera línea afectada (base 1).")
    line_end: int = Field(
        ge=1, description="Última línea afectada; mayor o igual que line_start."
    )
    severity: Severity = Field(description="Nivel de criticidad del hallazgo.")
    rule_id: str = Field(
        description=(
            "Estándar técnico real; si viene de una herramienta, con su nombre delante: "
            "'Bandit B608 / CWE-89', 'Ruff E722' u 'OWASP-A03'."
        )
    )
    category: Category = Field(description="Categoría del hallazgo.")
    vulnerable_snippet: str = Field(
        description="Líneas originales exactas del código recibido que presentan la falla."
    )
    where_exact: str = Field(description="Dónde: función o bloque y números de línea.")
    how_it_fails: str = Field(
        description="Cómo: mecanismo técnico de la falla o vector de explotación."
    )
    why_it_matters: str = Field(
        description="Por qué: impacto en negocio, producción, legal o mantenibilidad."
    )
    learning_note: str = Field(
        description="Lección: regla práctica y breve para no repetir el error."
    )
    suggested_fix_snippet: str = Field(
        description=(
            "Solo el fragmento corregido, con el cambio mínimo necesario. Nunca vacío: "
            "si se borra código, un comentario que lo indique."
        )
    )

    @field_validator(
        "rule_id",
        "vulnerable_snippet",
        "where_exact",
        "how_it_fails",
        "why_it_matters",
        "learning_note",
        "suggested_fix_snippet",
    )
    @classmethod
    def check_not_blank(cls, value: str, info: ValidationInfo) -> str:
        return _require_text(value, info.field_name)

    @model_validator(mode="after")
    def check_line_range(self) -> "LineFinding":
        if self.line_end < self.line_start:
            # Sin los valores recibidos: este texto se registra y se devuelve al modelo.
            raise ValueError("line_end no puede ser menor que line_start.")
        return self


class AuditReport(BaseModel):
    """Respuesta estructurada de la auditoría de un archivo Python."""

    summary: str = Field(description="Resumen ejecutivo breve de la auditoría, en español.")
    findings: list[LineFinding] = Field(
        description="Hallazgos detectados; lista vacía si no hay ninguno."
    )
    full_patched_code: str = Field(
        description=(
            "Archivo Python completo y corregido, con la misma funcionalidad. "
            "Los secretos redactados se reemplazan por os.getenv('NOMBRE'). "
            "Nunca incluye marcadores [REDACTED_*] ni valores secretos reales."
        )
    )

    @field_validator("summary")
    @classmethod
    def check_summary(cls, value: str, info: ValidationInfo) -> str:
        return _require_text(value, info.field_name)

    @field_validator("full_patched_code")
    @classmethod
    def check_patched_code(cls, value: str) -> str:
        # Un parche vacío compila y tiene cero hallazgos: engañaría al Quality Gate.
        # Los marcadores [REDACTED_*] los rechaza el Quality Gate (core/verifier.py),
        # para no perder las tarjetas de hallazgos.
        if not value.strip():
            raise ValueError("full_patched_code no puede estar vacío.")
        if _is_escaped_file(value):
            raise ValueError("full_patched_code debe tener saltos de línea reales.")
        return value


class LLMResult(BaseModel):
    """Salida unificada del router para cualquier proveedor.

    ``raw_json_valid`` indica que el JSON cumplió el esquema después de la limpieza
    de envoltorios; ``json_cleaned`` registra si esa limpieza fue necesaria.
    """

    model_name: str = Field(description="Nombre del modelo invocado.")
    provider: Provider = Field(description="Proveedor del modelo.")
    latency_ms: float = Field(ge=0, description="Latencia total en milisegundos.")
    input_tokens: int = Field(ge=0, description="Tokens de entrada.")
    output_tokens: int = Field(
        ge=0, description="Tokens de salida (en Gemini incluye los de razonamiento)."
    )
    estimated_cost_usd: float | None = Field(
        default=None,
        ge=0,
        description="Costo estimado en USD; None sin tarifa registrada o sin tokens medidos.",
    )
    raw_json_valid: bool = Field(
        description="Indica si el JSON cumplió el esquema tras la limpieza."
    )
    parsed_report: AuditReport | None = Field(
        default=None, description="Reporte validado; None si hubo un fallo."
    )
    error: str | None = Field(default=None, description="Mensaje de error en español.")
    retries: int = Field(default=0, ge=0, description="Reintentos realizados.")
    json_cleaned: bool = Field(
        default=False,
        description="Indica si se quitaron envoltorios antes de validar el JSON.",
    )

    @model_validator(mode="after")
    def check_consistency(self) -> "LLMResult":
        if self.raw_json_valid != (self.parsed_report is not None):
            raise ValueError("raw_json_valid debe coincidir con la presencia de parsed_report.")
        if self.parsed_report is None and not (self.error or "").strip():
            raise ValueError("error es obligatorio cuando no hay parsed_report.")
        return self


class StaticIssue(BaseModel):
    """Hallazgo individual de una herramienta de análisis estático."""

    tool: StaticTool = Field(description="Herramienta que reportó el hallazgo.")
    rule_id: str = Field(description="Código de la regla, p. ej. 'B608' o 'E722'.")
    line: int = Field(ge=1, description="Línea reportada.")
    message: str = Field(description="Mensaje original de la herramienta.")
    severity: str | None = Field(
        default=None, description="Severidad informada por la herramienta, si existe."
    )

    @property
    def label(self) -> str:
        return rule_label(self.tool, self.rule_id)


class StaticMetrics(BaseModel):
    """Métricas determinísticas (AST + Bandit + Ruff) de un archivo."""

    syntax_valid: bool = Field(description="Resultado de ast.parse.")
    syntax_error: str | None = Field(default=None, description="Detalle del error de sintaxis.")
    issues: list[StaticIssue] = Field(
        default_factory=list, description="Hallazgos de Bandit y Ruff."
    )
    tool_errors: list[str] = Field(
        default_factory=list,
        description="Fallos de ejecución de las herramientas; si hay, los conteos no son fiables.",
    )

    def _count(self, tool: StaticTool) -> int:
        return sum(1 for issue in self.issues if issue.tool == tool)

    # Los totales se derivan de la lista para que nunca puedan contradecirla.
    @computed_field
    @property
    def bandit_issues(self) -> int:
        return self._count("bandit")

    @computed_field
    @property
    def ruff_issues(self) -> int:
        return self._count("ruff")

    @computed_field
    @property
    def total_issues(self) -> int:
        return self.bandit_issues + self.ruff_issues

    @computed_field
    @property
    def security_issues(self) -> int:
        return self.bandit_issues


class QualityGateResult(BaseModel):
    """Veredicto determinístico Antes vs. Después sobre el parche del LLM."""

    gate_passed: bool = Field(description="Indica si el parche aprobó el Quality Gate.")
    gate_reason: str = Field(min_length=1, description="Motivo explícito del veredicto.")
    issues_reduced_pct: float | None = Field(
        default=None,
        le=100,
        description=(
            "Porcentaje de reducción de hallazgos; negativo si aumentan; "
            "None si no se pudo evaluar el parche."
        ),
    )
    issues_before: int | None = Field(
        default=None,
        ge=0,
        description="Hallazgos totales antes; None si el original no se pudo analizar.",
    )
    issues_after: int | None = Field(
        default=None,
        ge=0,
        description="Hallazgos totales después; None si no se pudo evaluar el parche.",
    )
    syntax_valid_after: bool | None = Field(
        default=None,
        description="Resultado de ast.parse sobre el parche; None si no hubo parche.",
    )
    security_issues_before: int | None = Field(
        default=None,
        ge=0,
        description="Hallazgos de seguridad antes; None si el original no se pudo analizar.",
    )
    security_issues_after: int | None = Field(
        default=None,
        ge=0,
        description="Hallazgos de seguridad después; None si no se pudo evaluar el parche.",
    )
    unified_diff: str = Field(default="", description="Diff unificado original vs. parche.")

    @model_validator(mode="after")
    def check_passed_evidence(self) -> "QualityGateResult":
        if not self.gate_passed:
            return self
        metrics = (
            self.issues_before,
            self.security_issues_before,
            self.issues_after,
            self.security_issues_after,
            self.issues_reduced_pct,
        )
        if any(value is None for value in metrics):
            raise ValueError("Un gate aprobado requiere las métricas antes y después completas.")
        if self.syntax_valid_after is not True:
            raise ValueError("Un gate aprobado requiere sintaxis válida en el parche.")
        # Único caso sin reducción que puede aprobar: no había hallazgos y sigue sin haberlos.
        if self.issues_before == 0 and self.issues_after == 0:
            if self.issues_reduced_pct != 0:
                raise ValueError("En el caso 0→0 la reducción de hallazgos debe ser 0.")
        elif self.issues_reduced_pct <= 0:
            raise ValueError("Un gate aprobado requiere una reducción de hallazgos mayor que 0.")
        return self
