"""Orquestación única de una auditoría (la usan la CLI y, en la Fase 4, la interfaz).

DLP -> análisis "antes" -> prompt y router -> Quality Gate -> anclaje -> SQLite.

El "antes" se cuenta sobre el original (solo local). El prompt, el diff y el anclaje
usan el código sanitizado, y los textos del análisis original se limpian aquí mismo.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from core.anchoring import AnchoredFinding, anchor_accuracy_pct, anchor_findings
from core.dlp_scrubber import RedactionVault, ScrubResult, scrub_code
from core.llm_providers import Transport
from core.llm_router import ENTRIES, run_llm
from core.schemas import LLMResult, QualityGateResult, StaticIssue, StaticMetrics
from core.static_analyzer import analyze_code
from core.telemetry_db import DEFAULT_DB_PATH, AuditRecord, RunMode, save_audit
from core.verifier import evaluate_quality_gate
from prompts.audit_prompt import OMITTED_MESSAGE, PROMPT_VERSION


@dataclass(frozen=True)
class AuditOutcome:
    """Todo lo que se puede mostrar de una auditoría; no contiene el código original."""

    file_name: str
    scrubbed: ScrubResult
    before: StaticMetrics
    after: StaticMetrics | None
    llm: LLMResult
    gate: QualityGateResult
    findings: list[AnchoredFinding]
    anchor_accuracy_pct: float | None
    warnings: list[str]
    audit_id: int | None
    error: str | None = None  # fallo inesperado del pipeline (no del modelo)


def _issue_key(issue: StaticIssue) -> tuple[str, str, int]:
    return issue.tool, issue.rule_id, issue.line


def make_safe_metrics(original: StaticMetrics, sanitized: StaticMetrics) -> StaticMetrics:
    """Para un original con datos redactados: conserva sus conteos, no sus textos.

    Los mensajes se toman del código sanitizado y el detalle de los errores (stderr) se omite.
    """
    messages = {_issue_key(issue): issue.message for issue in sanitized.issues}
    issues = [
        issue.model_copy(update={"message": messages.get(_issue_key(issue), OMITTED_MESSAGE)})
        for issue in original.issues
    ]
    errors = [f"{error.split(':')[0]}: {OMITTED_MESSAGE}" for error in original.tool_errors]
    return original.model_copy(update={"issues": issues, "tool_errors": errors})


def _analyze_before(code: str, scrubbed: ScrubResult) -> StaticMetrics:
    original = analyze_code(code)
    if scrubbed.count == 0:
        return original
    return make_safe_metrics(original, analyze_code(scrubbed.sanitized_code))


def _record(outcome: AuditOutcome, run_mode: RunMode) -> AuditRecord:
    llm, gate = outcome.llm, outcome.gate
    billed = llm.input_tokens + llm.output_tokens > 0  # sin tokens no hay nada que medir
    return AuditRecord(
        file_name=outcome.file_name,
        model_name=llm.model_name,
        provider=llm.provider,
        prompt_version=PROMPT_VERSION,
        latency_ms=llm.latency_ms if llm.latency_ms > 0 else None,  # también en fallos
        input_tokens=llm.input_tokens if billed else None,
        output_tokens=llm.output_tokens if billed else None,
        estimated_cost_usd=llm.estimated_cost_usd,
        secrets_redacted=outcome.scrubbed.count,
        raw_json_valid=llm.raw_json_valid,
        json_cleaned=llm.json_cleaned,
        retries=llm.retries,
        anchor_accuracy_pct=outcome.anchor_accuracy_pct,
        syntax_valid_after=gate.syntax_valid_after,
        issues_before=gate.issues_before,
        issues_after=gate.issues_after,
        security_before=gate.security_issues_before,
        security_after=gate.security_issues_after,
        issues_reduced_pct=gate.issues_reduced_pct,
        gate_passed=gate.gate_passed,
        gate_reason=gate.gate_reason,
        error=outcome.error or llm.error,
        run_mode=run_mode,
    )


@dataclass
class _Progress:
    """Lo obtenido hasta el momento, para no perderlo si una etapa falla."""

    scrubbed: ScrubResult = field(default_factory=lambda: ScrubResult("", (), RedactionVault({})))
    before: StaticMetrics = field(
        default_factory=lambda: StaticMetrics(
            syntax_valid=False, tool_errors=["Análisis no completado"]
        )
    )
    llm: LLMResult | None = None
    warnings: list[str] = field(default_factory=list)


def _prepare(code: str, progress: _Progress) -> None:
    progress.scrubbed = scrubbed = scrub_code(code)
    progress.before = _analyze_before(code, scrubbed)


def _complete(
    file_name: str,
    entry: str,
    env: Mapping[str, str] | None,
    transport: Transport | None,
    progress: _Progress,
) -> AuditOutcome:
    scrubbed, before = progress.scrubbed, progress.before
    progress.llm = llm = run_llm(
        entry,
        scrubbed,
        before.issues,
        env=env,
        warnings=progress.warnings,
        transport=transport,
    )
    report = llm.parsed_report
    patch = report.full_patched_code if report else None
    after = analyze_code(patch) if patch is not None else None
    gate = evaluate_quality_gate(scrubbed.sanitized_code, patch, before, after)
    findings = anchor_findings(report, scrubbed.sanitized_code)
    return AuditOutcome(
        file_name=file_name,
        scrubbed=scrubbed,
        before=before,
        after=after,
        llm=llm,
        gate=gate,
        findings=findings,
        anchor_accuracy_pct=anchor_accuracy_pct(findings),
        warnings=progress.warnings,
        audit_id=None,
    )


def _not_executed(entry: str, message: str) -> LLMResult:
    return LLMResult(
        model_name="(sin ejecutar)",
        provider=ENTRIES.get(entry, ("openai", ""))[0],
        latency_ms=0,
        input_tokens=0,
        output_tokens=0,
        raw_json_valid=False,
        error=message,
    )


def _failed_outcome(file_name: str, entry: str, progress: _Progress, message: str) -> AuditOutcome:
    before = progress.before
    measured = before.syntax_valid and not before.tool_errors
    gate = QualityGateResult(
        gate_passed=False,
        gate_reason=message,
        issues_before=before.total_issues if measured else None,
        security_issues_before=before.security_issues if measured else None,
    )
    return AuditOutcome(
        file_name=file_name,
        scrubbed=progress.scrubbed,
        before=before,
        after=None,
        llm=progress.llm or _not_executed(entry, message),
        gate=gate,
        findings=[],
        anchor_accuracy_pct=None,
        warnings=progress.warnings,
        audit_id=None,
        error=message,
    )


def _unexpected(error: Exception) -> str:
    # Solo el tipo: el texto de la excepción podría incluir código o secretos.
    return f"Error inesperado en la auditoría ({type(error).__name__})"


def _persist(outcome: AuditOutcome, run_mode: RunMode, db_path: Path) -> AuditOutcome:
    try:
        audit_id, db_error = save_audit(_record(outcome, run_mode), db_path)
    except Exception as error:
        audit_id, db_error = None, f"No se pudo registrar la auditoría ({type(error).__name__})"
    if db_error:
        outcome.warnings.append(db_error)
    return replace(outcome, audit_id=audit_id)


@dataclass(frozen=True)
class PreparedAudit:
    """Resultado del paso previo (DLP + análisis "antes"): nada ha salido a un proveedor."""

    file_name: str
    scrubbed: ScrubResult
    before: StaticMetrics


def prepare_audit(code: str, file_name: str) -> PreparedAudit:
    """Paso local: DLP y análisis "antes". La interfaz lo muestra antes de confirmar el envío."""
    progress = _Progress()
    _prepare(code, progress)
    return PreparedAudit(Path(file_name).name, progress.scrubbed, progress.before)


def run_prepared(
    prepared: PreparedAudit,
    entry: str,
    *,
    run_mode: RunMode = "single",
    db_path: Path = DEFAULT_DB_PATH,
    env: Mapping[str, str] | None = None,
    transport: Transport | None = None,
) -> AuditOutcome:
    """Envía lo ya sanitizado al modelo, aplica el gate y registra; nunca lanza."""
    progress = _Progress(scrubbed=prepared.scrubbed, before=prepared.before)
    try:
        outcome = _complete(prepared.file_name, entry, env, transport, progress)
    except Exception as error:
        outcome = _failed_outcome(prepared.file_name, entry, progress, _unexpected(error))
    return _persist(outcome, run_mode, db_path)


def run_audit(
    code: str,
    file_name: str,
    entry: str,
    *,
    run_mode: RunMode = "single",
    db_path: Path = DEFAULT_DB_PATH,
    env: Mapping[str, str] | None = None,
    transport: Transport | None = None,
) -> AuditOutcome:
    """Ejecuta la auditoría completa; nunca lanza: los fallos quedan en el resultado."""
    progress = _Progress()
    name = "(desconocido)"
    try:
        name = Path(file_name).name  # sin rutas locales en la telemetría
        _prepare(code, progress)
        outcome = _complete(name, entry, env, transport, progress)
    except Exception as error:
        outcome = _failed_outcome(name, entry, progress, _unexpected(error))
    return _persist(outcome, run_mode, db_path)
