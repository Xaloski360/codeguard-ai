"""Ejecución de varios archivos contra uno o más modelos (lotes y benchmark, UI y CLI).

Cada archivo pasa una sola vez por el DLP; luego se envía a cada entrada con una pausa
entre llamadas (los límites gratuitos de los proveedores son bajos).
"""

import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.llm_providers import Transport
from core.pipeline import AuditOutcome, prepare_audit, run_audit, run_prepared
from core.telemetry_db import DEFAULT_DB_PATH, RunMode

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "samples"
MAX_FILE_BYTES = 200_000
ProgressCallback = Callable[[int, int, str], None]


@dataclass(frozen=True)
class SourceFile:
    name: str
    code: str


@dataclass(frozen=True)
class BatchRun:
    entry: str
    outcome: AuditOutcome


def decode_source(name: str, data: bytes) -> SourceFile:
    """Convierte bytes subidos en texto; ValueError con mensaje en español si no sirve."""
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{name}: supera {MAX_FILE_BYTES} bytes")
    try:
        return SourceFile(Path(name).name, data.decode("utf-8-sig"))
    except UnicodeError:
        raise ValueError(f"{name}: no es texto UTF-8") from None


def list_samples(samples_dir: Path = SAMPLES_DIR) -> list[Path]:
    return sorted(samples_dir.glob("*.py"))


def load_sources(paths: Sequence[Path]) -> tuple[list[SourceFile], list[str]]:
    """Lee archivos locales; devuelve (archivos, avisos de los que no se pudieron leer)."""
    sources: list[SourceFile] = []
    problems: list[str] = []
    for path in paths:
        try:
            sources.append(decode_source(path.name, path.read_bytes()))
        except (OSError, ValueError) as error:
            problems.append(
                str(error) if isinstance(error, ValueError) else f"{path.name}: ilegible"
            )
    return sources, problems


def _audit_file(
    source: SourceFile,
    entries: Sequence[str],
    run_mode: RunMode,
    db_path: Path,
    env: Mapping[str, str] | None,
    transport: Transport | None,
) -> Iterator[BatchRun]:
    try:
        prepared = prepare_audit(source.code, source.name)
    except Exception:  # el DLP falló: run_audit registra el fallo por cada entrada
        prepared = None
    options = {"run_mode": run_mode, "db_path": db_path, "env": env, "transport": transport}
    for entry in entries:
        if prepared is None:
            yield BatchRun(entry, run_audit(source.code, source.name, entry, **options))
        else:
            yield BatchRun(entry, run_prepared(prepared, entry, **options))


def run_many(
    files: Sequence[SourceFile],
    entries: Sequence[str],
    *,
    run_mode: RunMode,
    pause_seconds: float = 0.0,
    db_path: Path = DEFAULT_DB_PATH,
    env: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    on_progress: ProgressCallback | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[BatchRun]:
    """Audita cada archivo con cada entrada; nunca lanza. La pausa no aplica al modelo local."""
    total = len(files) * len(entries)
    runs: list[BatchRun] = []
    for source in files:
        for run in _audit_file(source, entries, run_mode, db_path, env, transport):
            runs.append(run)
            if on_progress:
                on_progress(len(runs), total, f"{source.name} / {run.entry}")
            if pause_seconds > 0 and run.entry != "ollama" and len(runs) < total:
                sleep(pause_seconds)
    return runs
