"""Telemetría LLMOps en SQLite local (sección 6 del contrato).

Solo se guardan métricas y textos propios (motivo del gate, error en español):
nunca código, parches, diffs ni valores secretos. Lo no medible queda en NULL.
Un fallo de la base de datos se informa, pero no interrumpe la auditoría.

``latency_ms`` es la latencia observada, también en fallos (p. ej. un 504); es NULL solo si
no se llegó a llamar. Tokens y costo son NULL cuando el proveedor no los informó. En el
resumen, ``audits`` cuenta todos los registros (incluidos fallos de configuración) y
``calls_measured`` los que tienen tokens.
"""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "codeguard.db"
RunMode = Literal["single", "batch", "benchmark"]

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        file_name TEXT NOT NULL,
        model_name TEXT NOT NULL,
        provider TEXT NOT NULL,
        prompt_version TEXT NOT NULL,
        latency_ms REAL,
        input_tokens INTEGER,
        output_tokens INTEGER,
        estimated_cost_usd REAL,
        secrets_redacted INTEGER NOT NULL,
        raw_json_valid INTEGER NOT NULL,
        json_cleaned INTEGER NOT NULL,
        retries INTEGER NOT NULL,
        anchor_accuracy_pct REAL,
        syntax_valid_after INTEGER,
        issues_before INTEGER,
        issues_after INTEGER,
        security_before INTEGER,
        security_after INTEGER,
        issues_reduced_pct REAL,
        gate_passed INTEGER NOT NULL,
        gate_reason TEXT NOT NULL,
        human_decision TEXT NOT NULL DEFAULT 'pending'
            CHECK (human_decision IN ('pending', 'accepted', 'rejected')),
        error TEXT,
        run_mode TEXT NOT NULL CHECK (run_mode IN ('single', 'batch', 'benchmark'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS manual_baseline (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_name TEXT NOT NULL,
        minutes_manual REAL NOT NULL CHECK (minutes_manual > 0),
        issues_found_manual INTEGER NOT NULL CHECK (issues_found_manual >= 0),
        notes TEXT NOT NULL DEFAULT '',
        timestamp TEXT NOT NULL
    )
    """,
)

_INSERT_AUDIT = """
    INSERT INTO audits (
        timestamp, file_name, model_name, provider, prompt_version, latency_ms,
        input_tokens, output_tokens, estimated_cost_usd, secrets_redacted, raw_json_valid,
        json_cleaned, retries, anchor_accuracy_pct, syntax_valid_after, issues_before,
        issues_after, security_before, security_after, issues_reduced_pct, gate_passed,
        gate_reason, human_decision, error, run_mode
    ) VALUES (
        :timestamp, :file_name, :model_name, :provider, :prompt_version, :latency_ms,
        :input_tokens, :output_tokens, :estimated_cost_usd, :secrets_redacted, :raw_json_valid,
        :json_cleaned, :retries, :anchor_accuracy_pct, :syntax_valid_after, :issues_before,
        :issues_after, :security_before, :security_after, :issues_reduced_pct, :gate_passed,
        :gate_reason, :human_decision, :error, :run_mode
    )
"""

# AVG de SQLite ignora los NULL: lo no medible no arrastra los promedios a cero.
_SUMMARY = """
    SELECT model_name, provider,
           COUNT(*) AS audits,
           COUNT(input_tokens) AS calls_measured,
           AVG(raw_json_valid) * 100 AS json_valid_pct,
           AVG(gate_passed) * 100 AS gate_pass_pct,
           AVG(latency_ms) AS avg_latency_ms,
           AVG(input_tokens) AS avg_input_tokens,
           AVG(output_tokens) AS avg_output_tokens,
           AVG(estimated_cost_usd) AS avg_cost_usd,
           SUM(estimated_cost_usd) AS total_cost_usd,
           AVG(anchor_accuracy_pct) AS avg_anchor_accuracy_pct,
           AVG(issues_before) AS avg_issues_before,
           AVG(issues_after) AS avg_issues_after,
           AVG(issues_reduced_pct) AS avg_issues_reduced_pct
    FROM audits
    GROUP BY model_name, provider
    ORDER BY provider, model_name
"""


@dataclass(frozen=True, kw_only=True)
class AuditRecord:
    file_name: str
    model_name: str
    provider: str
    prompt_version: str
    latency_ms: float | None
    input_tokens: int | None
    output_tokens: int | None
    estimated_cost_usd: float | None
    secrets_redacted: int
    raw_json_valid: bool
    json_cleaned: bool
    retries: int
    anchor_accuracy_pct: float | None
    syntax_valid_after: bool | None
    issues_before: int | None
    issues_after: int | None
    security_before: int | None
    security_after: int | None
    issues_reduced_pct: float | None
    gate_passed: bool
    gate_reason: str
    error: str | None
    run_mode: RunMode = "single"
    human_decision: Literal["pending", "accepted", "rejected"] = "pending"


AUDIT_COLUMNS = frozenset({"id", "timestamp", *(item.name for item in fields(AuditRecord))})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Abre la base (creando tablas), confirma si todo va bien y siempre la cierra."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(db_path, timeout=10)
    try:
        connection.row_factory = sqlite3.Row
        with connection:  # commit o rollback automático
            for statement in _SCHEMA:
                connection.execute(statement)
            yield connection
    finally:
        connection.close()


def _failure(action: str, error: Exception) -> str:
    return f"No se pudo {action} en SQLite ({type(error).__name__}); la auditoría no se ve afectada"


def save_audit(
    record: AuditRecord, db_path: Path = DEFAULT_DB_PATH
) -> tuple[int | None, str | None]:
    """Devuelve (id, None) o (None, mensaje de error)."""
    try:
        with _connect(db_path) as connection:
            cursor = connection.execute(_INSERT_AUDIT, {"timestamp": _now(), **asdict(record)})
            return cursor.lastrowid, None
    except (sqlite3.Error, OSError, OverflowError, UnicodeError) as error:
        return None, _failure("guardar la auditoría", error)


def save_manual_baseline(
    file_name: str,
    minutes_manual: float,
    issues_found_manual: int,
    notes: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[int | None, str | None]:
    """Registra una revisión manual cronometrada (evidencia Antes vs. Después)."""
    sql = (
        "INSERT INTO manual_baseline "
        "(file_name, minutes_manual, issues_found_manual, notes, timestamp) "
        "VALUES (?, ?, ?, ?, ?)"
    )
    values = (file_name, minutes_manual, issues_found_manual, notes, _now())
    try:
        with _connect(db_path) as connection:
            return connection.execute(sql, values).lastrowid, None
    except (sqlite3.Error, OSError, OverflowError, UnicodeError) as error:
        return None, _failure("guardar la línea base manual", error)


def summarize(db_path: Path = DEFAULT_DB_PATH) -> tuple[list[dict[str, Any]], str | None]:
    """Promedios por modelo; los valores NULL no participan."""
    try:
        with _connect(db_path) as connection:
            return [dict(row) for row in connection.execute(_SUMMARY)], None
    except (sqlite3.Error, OSError) as error:
        return [], _failure("leer el resumen", error)


def init_db(db_path: Path = DEFAULT_DB_PATH) -> str | None:
    """Crea la base con su esquema si no existe; devuelve un mensaje si falla."""
    try:
        with _connect(db_path):
            return None
    except (sqlite3.Error, OSError) as error:
        return _failure("crear la base de datos", error)


def set_human_decision(
    audit_id: int,
    decision: Literal["pending", "accepted", "rejected"],
    db_path: Path = DEFAULT_DB_PATH,
) -> str | None:
    """Registra Aceptar/Rechazar del parche; devuelve un mensaje si no se pudo guardar."""
    try:
        with _connect(db_path) as connection:
            cursor = connection.execute(
                "UPDATE audits SET human_decision = ? WHERE id = ?", (decision, audit_id)
            )
            return None if cursor.rowcount else "No existe la auditoría indicada"
    except (sqlite3.Error, OSError) as error:
        return _failure("guardar la decisión", error)


def _fetch(query: str, db_path: Path, action: str) -> tuple[list[dict[str, Any]], str | None]:
    try:
        with _connect(db_path) as connection:
            return [dict(row) for row in connection.execute(query)], None
    except (sqlite3.Error, OSError) as error:
        return [], _failure(action, error)


def fetch_audits(db_path: Path = DEFAULT_DB_PATH) -> tuple[list[dict[str, Any]], str | None]:
    """Todas las auditorías (más recientes primero) para la pestaña de gobernanza."""
    return _fetch("SELECT * FROM audits ORDER BY id DESC", db_path, "leer el historial")


def fetch_baselines(db_path: Path = DEFAULT_DB_PATH) -> tuple[list[dict[str, Any]], str | None]:
    return _fetch(
        "SELECT * FROM manual_baseline ORDER BY id DESC", db_path, "leer la línea base manual"
    )
