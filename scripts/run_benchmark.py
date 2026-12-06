"""Benchmark por consola: los mismos archivos contra varios modelos, con CSV de evidencia.

Uso (desde la raíz del repo):
    python scripts/run_benchmark.py --pause 5
    python scripts/run_benchmark.py --models gemini groq --files samples/01_sql_injection_auth.py
"""

import argparse
import sys
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.availability import check_ollama, entry_statuses  # noqa: E402
from core.batch import SourceFile, list_samples, load_sources, run_many  # noqa: E402
from core.llm_providers import Transport  # noqa: E402
from core.llm_router import ENTRIES, load_environment  # noqa: E402
from core.reports import outcome_row, summarize_benchmark  # noqa: E402
from core.telemetry_db import DEFAULT_DB_PATH  # noqa: E402
from ui.export import excel_csv  # noqa: E402

EVIDENCE_DIR = ROOT / "docs" / "evidencia"


def usable_entries(
    requested: list[str], env: Mapping[str, str], ollama_online: bool
) -> tuple[list[str], list[str]]:
    """Separa las entradas disponibles de las que se omiten (con su motivo)."""
    statuses = entry_statuses(env, ollama_online)
    usable = [entry for entry in requested if statuses[entry].available]
    skipped = [f"{e}: {statuses[e].detail}" for e in requested if not statuses[e].available]
    return usable, skipped


def run_benchmark(
    files: list[SourceFile],
    entries: list[str],
    *,
    pause: float,
    out_dir: Path = EVIDENCE_DIR,
    db_path: Path = DEFAULT_DB_PATH,
    env: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
) -> tuple[Path, list[dict]]:
    """Ejecuta y escribe el CSV con fecha en el nombre; devuelve (ruta, filas)."""
    extra = {} if sleep is None else {"sleep": sleep}
    runs = run_many(
        files, entries, run_mode="benchmark", pause_seconds=pause, db_path=db_path,
        env=env, transport=transport, on_progress=_print_progress, **extra,
    )  # fmt: skip
    rows = [outcome_row(run.entry, run.outcome) for run in runs]
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
    path = out_dir / f"benchmark_{stamp}.csv"
    # Para Excel en español: ";", coma decimal, encabezados en español y BOM (el texto ya lo trae).
    path.write_text(excel_csv(rows), encoding="utf-8", newline="")
    return path, rows


def _print_progress(done: int, total: int, label: str) -> None:
    print(f"[{done}/{total}] {label}")


def _print_summary(rows: list[dict]) -> None:
    print("\nResumen por modelo")
    for item in summarize_benchmark(rows):
        latency = item["avg_latency_ms"]
        cost = item["total_cost_usd"]
        print(
            f"  {item['entry']:<11} gate {item['gate_pass_pct']:.0f} % | JSON válido "
            f"{item['json_valid_pct']:.0f} % | latencia "
            f"{'n/d' if latency is None else f'{latency:.0f} ms'} | costo "
            f"{'n/d' if cost is None else f'{cost:.4f} USD'}"
        )


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Benchmark multi-modelo de CodeGuard AI.")
    parser.add_argument("--models", nargs="+", choices=list(ENTRIES), default=list(ENTRIES))
    parser.add_argument("--files", nargs="+", type=Path, help="Archivos .py (por defecto samples/)")
    parser.add_argument("--pause", type=float, default=5.0, help="Segundos entre llamadas")
    parser.add_argument("--out-dir", type=Path, default=EVIDENCE_DIR)
    args = parser.parse_args(argv)

    env = load_environment()
    entries, skipped = usable_entries(args.models, env, check_ollama(env))
    for message in skipped:
        print(f"[Omitido] {message}", file=sys.stderr)
    files, problems = load_sources(args.files or list_samples())
    for message in problems:
        print(f"[Aviso] {message}", file=sys.stderr)
    if not entries or not files:
        print("No hay modelos disponibles o archivos que auditar.", file=sys.stderr)
        return 2
    path, rows = run_benchmark(files, entries, pause=max(args.pause, 0.0), out_dir=args.out_dir)
    _print_summary(rows)
    print(f"\nCSV guardado en {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
