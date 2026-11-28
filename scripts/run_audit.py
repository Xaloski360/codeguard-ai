"""CLI de prueba: ejecuta el pipeline completo sobre un archivo.

Uso (desde la raíz del repo):
    python scripts/run_audit.py --model gemini --file samples/02_hardcoded_secrets_etl.py
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.llm_router import ENTRIES  # noqa: E402
from core.pipeline import AuditOutcome, run_audit  # noqa: E402
from core.schemas import StaticMetrics  # noqa: E402

MAX_FILE_BYTES = 200_000


def _show(value: object, suffix: str = "") -> str:
    return "no medible" if value is None else f"{value}{suffix}"


def _print_dlp(outcome: AuditOutcome) -> None:
    print(f"\n[DLP] Datos redactados: {outcome.scrubbed.count}")
    for finding in outcome.scrubbed.findings:
        print(f"  Línea {finding.line}: {finding.secret_type.value}")


def _print_metrics(title: str, metrics: StaticMetrics | None) -> None:
    if metrics is None:
        print(f"\n[{title}] Sin parche que analizar")
        return
    if metrics.tool_errors:
        print(f"\n[{title}] Análisis incompleto:")
        for error in metrics.tool_errors:
            print(f"  {error}")
        return
    print(f"\n[{title}] Bandit: {metrics.bandit_issues} | Ruff: {metrics.ruff_issues}")
    for issue in metrics.issues:
        print(f"  Línea {issue.line}: {issue.label}")


def _print_findings(outcome: AuditOutcome) -> None:
    report = outcome.llm.parsed_report
    if report is None:
        return
    print(f"\n[Resumen del modelo] {report.summary}")
    print(f"\n[Hallazgos del modelo] {len(outcome.findings)}")
    for item in outcome.findings:
        finding = item.finding
        anchor = "anclado" if item.anchor_verified else "NO anclado"
        print(
            f"  Líneas {finding.line_start}-{finding.line_end} | {finding.severity} | "
            f"{finding.rule_id} | {anchor}"
        )
        print(f"    {finding.how_it_fails}")


def _print_verdict(outcome: AuditOutcome) -> None:
    llm, gate = outcome.llm, outcome.gate
    print(f"\n[Quality Gate] {'APROBADO' if gate.gate_passed else 'RECHAZADO'}: {gate.gate_reason}")
    print(f"  Hallazgos: {_show(gate.issues_before)} -> {_show(gate.issues_after)}")
    print(
        f"  Seguridad: {_show(gate.security_issues_before)} -> "
        f"{_show(gate.security_issues_after)}"
    )
    pct = None if gate.issues_reduced_pct is None else round(gate.issues_reduced_pct, 1)
    print(f"  Reducción: {_show(pct, ' %')}")
    anchor = outcome.anchor_accuracy_pct
    print(f"  Anclaje: {_show(None if anchor is None else round(anchor, 1), ' %')}")
    cost = llm.estimated_cost_usd
    print(f"\n[LLM] {llm.provider} / {llm.model_name}")
    print(f"  JSON válido: {llm.raw_json_valid} | limpieza: {llm.json_cleaned}")
    print(f"  Reintentos: {llm.retries} | latencia: {llm.latency_ms:.0f} ms")
    print(f"  Tokens: entrada {llm.input_tokens} | salida {llm.output_tokens}")
    print(f"  Costo estimado: {_show(None if cost is None else f'{cost:.6f}', ' USD')}")
    if llm.error:
        print(f"  Error: {llm.error}")


def print_outcome(outcome: AuditOutcome) -> None:
    print(f"=== CodeGuard AI: {outcome.file_name} ===")
    _print_dlp(outcome)
    _print_metrics("Antes", outcome.before)
    _print_metrics("Después", outcome.after)
    _print_findings(outcome)
    _print_verdict(outcome)
    for warning in outcome.warnings:
        print(f"\n[Aviso] {warning}")
    print(f"\n[SQLite] id de auditoría: {_show(outcome.audit_id)}")


def _read_source(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"el archivo supera {MAX_FILE_BYTES} bytes")
    return path.read_text(encoding="utf-8-sig")


def main(argv: list[str] | None = None) -> int:
    """Códigos de salida: 0 auditoría completa, 1 fallo del modelo, 2 fallo local."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Audita un archivo Python con CodeGuard AI.")
    parser.add_argument("--model", required=True, choices=list(ENTRIES), help="Entrada del router")
    parser.add_argument("--file", required=True, type=Path, help="Archivo .py a auditar")
    args = parser.parse_args(argv)
    try:
        code = _read_source(args.file)
    except (OSError, UnicodeError, ValueError) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        print(f"No se pudo leer el archivo: {detail}", file=sys.stderr)
        return 2
    try:
        outcome = run_audit(code, args.file.name, args.model)
        print_outcome(outcome)
    except Exception as error:  # la demo nunca muestra un traceback
        print(f"Error inesperado en la auditoría ({type(error).__name__})", file=sys.stderr)
        return 2
    if outcome.error:
        print(outcome.error, file=sys.stderr)
        return 2
    return 0 if outcome.llm.raw_json_valid else 1


if __name__ == "__main__":
    sys.exit(main())
