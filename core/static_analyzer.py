"""Análisis estático determinístico: ast.parse + Bandit + Ruff.

El código auditado nunca se ejecuta ni se importa: solo se analiza como texto.
"""

import ast
import io
import json
import os
import subprocess  # nosec B404  # - solo lanza Bandit y Ruff
import sys
import tokenize
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from core.schemas import StaticIssue, StaticMetrics

RUFF_CONFIG_PATH = Path(__file__).resolve().parent.parent / "ruff.toml"
DEFAULT_TIMEOUT_SECONDS = 60.0
AUDITED_FILE_NAME = "audited_code.py"
_MAX_DETAIL_CHARS = 300

Parser = Callable[[Any], list[StaticIssue]]


class ToolFailure(Exception):
    """Una herramienta no entregó un resultado fiable."""


def check_syntax(code: str) -> tuple[bool, str | None]:
    """Valida la sintaxis con ast.parse sin ejecutar el código."""
    try:
        ast.parse(code.removeprefix("﻿"))
    except SyntaxError as error:
        return False, f"Línea {error.lineno or 1}: {error.msg}"
    except (ValueError, RecursionError, MemoryError) as error:
        return False, f"No se pudo analizar el código: {type(error).__name__}"
    return True, None


def _is_utf8_declared(source: bytes) -> bool:
    # Una cookie "coding:" distinta haría que cada herramienta leyera un código diferente.
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    except (SyntaxError, LookupError):
        return False
    return encoding in ("utf-8", "utf-8-sig")


def _tool_environment() -> dict[str, str]:
    # Las variables RUFF_* podrían alterar los conteos entre equipos.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("RUFF_")}
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    return env


def _execute(args: list[str], workdir: Path, timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603  # nosec B603  # - lista fija, sin shell
            [sys.executable, "-m", *args],
            cwd=workdir,
            env=_tool_environment(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ToolFailure(f"superó el tiempo máximo de {timeout:g} s.") from error
    except OSError as error:
        raise ToolFailure(f"no se pudo ejecutar ({type(error).__name__}).") from error


def _load_output(process: subprocess.CompletedProcess[str], tool: str) -> Any:
    detail = process.stderr.strip()[-_MAX_DETAIL_CHARS:]
    if f"No module named {tool}" in process.stderr:
        raise ToolFailure("no está instalado en este entorno de Python.")
    # 0 = sin hallazgos, 1 = con hallazgos; cualquier otro código es una falla.
    if process.returncode not in (0, 1):
        raise ToolFailure(f"terminó con código {process.returncode}. {detail}")
    try:
        return json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise ToolFailure(f"no devolvió una salida JSON válida. {detail}") from error


def _safe_line(value: object) -> int:
    return value if isinstance(value, int) and value >= 1 else 1


def _parse_ruff(data: Any) -> list[StaticIssue]:
    if not isinstance(data, list):
        raise ToolFailure("devolvió un JSON con formato inesperado.")
    return [
        StaticIssue(
            tool="ruff",
            rule_id=item.get("code") or "invalid-syntax",
            line=_safe_line((item.get("location") or {}).get("row")),
            message=item["message"],
            severity=item.get("severity"),
        )
        for item in data
    ]


def _parse_bandit(data: Any) -> list[StaticIssue]:
    if data["errors"]:
        reasons = "; ".join(str(item.get("reason", item)) for item in data["errors"])
        raise ToolFailure(f"informó errores internos: {reasons[:_MAX_DETAIL_CHARS]}")
    if not any(name != "_totals" for name in data["metrics"]):
        raise ToolFailure("no analizó el archivo.")
    return [
        StaticIssue(
            tool="bandit",
            rule_id=item["test_id"],
            line=_safe_line(item.get("line_number")),
            message=item["issue_text"],
            severity=item.get("issue_severity"),
        )
        for item in data["results"]
    ]


def _run_tool(
    tool: str, args: list[str], parser: Parser, workdir: Path, timeout: float
) -> list[StaticIssue]:
    process = _execute([tool, *args], workdir, timeout)
    # Bandit registra en stderr las reglas que fallan y sigue como si nada.
    if "Bandit internal error" in process.stderr:
        raise ToolFailure("falló internamente al ejecutar una de sus reglas.")
    try:
        issues = parser(_load_output(process, tool))
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise ToolFailure("devolvió un JSON con formato inesperado.") from error
    if process.returncode == 1 and not issues:
        raise ToolFailure("terminó con código 1 sin informar hallazgos.")
    return issues


def _run_all_tools(
    source: bytes, timeout: float, ruff_config: Path
) -> tuple[list[StaticIssue], list[str]]:
    ruff_args = ["check", "--config", str(ruff_config.resolve()), "--ignore-noqa", "--no-cache"]
    ruff_args += ["--output-format", "json", AUDITED_FILE_NAME]
    bandit_args = ["-q", "--ignore-nosec", "-f", "json", AUDITED_FILE_NAME]
    tools: list[tuple[str, str, list[str], Parser]] = [
        ("Bandit", "bandit", bandit_args, _parse_bandit),
        ("Ruff", "ruff", ruff_args, _parse_ruff),
    ]
    issues: list[StaticIssue] = []
    errors: list[str] = []
    # Carpeta aislada: no hay archivos de configuración ajenos que alteren los conteos.
    # ignore_cleanup_errors: en Windows un antivirus puede retener el archivo un instante.
    with TemporaryDirectory(prefix="codeguard_", ignore_cleanup_errors=True) as folder:
        workdir = Path(folder)
        (workdir / AUDITED_FILE_NAME).write_bytes(source)
        for label, tool, args, parser in tools:
            try:
                issues.extend(_run_tool(tool, args, parser, workdir, timeout))
            except ToolFailure as failure:
                errors.append(f"{label}: {failure}")
    return sorted(issues, key=lambda issue: (issue.line, issue.tool, issue.rule_id)), errors


def _failed(syntax_valid: bool, syntax_error: str | None, reason: str) -> StaticMetrics:
    return StaticMetrics(syntax_valid=syntax_valid, syntax_error=syntax_error, tool_errors=[reason])


def analyze_code(
    code: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ruff_config: Path = RUFF_CONFIG_PATH,
) -> StaticMetrics:
    """Analiza el código; si algo falla se informa en ``tool_errors``, nunca como 0 hallazgos."""
    syntax_valid, syntax_error = check_syntax(code)
    if not syntax_valid:
        reason = "Bandit y Ruff no se ejecutaron: el código tiene errores de sintaxis."
        return _failed(False, syntax_error, reason)
    try:
        source = code.removeprefix("﻿").encode("utf-8")
        if not _is_utf8_declared(source):
            reason = "Bandit y Ruff no se ejecutaron: el archivo declara una codificación no UTF-8."
            return _failed(True, None, reason)
        issues, errors = _run_all_tools(source, timeout, ruff_config)
    except (OSError, UnicodeError) as error:
        reason = f"No se pudo preparar el análisis estático ({type(error).__name__})."
        return _failed(True, None, reason)
    return StaticMetrics(syntax_valid=True, issues=issues, tool_errors=errors)
