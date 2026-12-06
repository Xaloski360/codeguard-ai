"""Respalda la base de telemetría con fecha y crea una vacía con el esquema.

Uso (desde la raíz del repo):
    python scripts/reset_db.py            # pide confirmación
    python scripts/reset_db.py --yes      # sin preguntar
    python scripts/reset_db.py --db ruta/de/prueba.db
"""

import argparse
import shutil
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.telemetry_db import DEFAULT_DB_PATH, init_db  # noqa: E402


def _free_backup_path(db_path: Path, stamp: str) -> Path:
    """Nunca reutiliza un respaldo existente: añade sufijo incremental."""
    candidate = db_path.with_name(f"{db_path.stem}_{stamp}.db.bak")
    counter = 1
    while candidate.exists():
        candidate = db_path.with_name(f"{db_path.stem}_{stamp}_{counter}.db.bak")
        counter += 1
    return candidate


def reset_database(db_path: Path, now: datetime | None = None) -> tuple[Path | None, str | None]:
    """Devuelve (ruta del respaldo o None si no había base, mensaje de error)."""
    backup: Path | None = None
    try:
        if db_path.exists():
            stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
            backup = _free_backup_path(db_path, stamp)
            shutil.copy2(db_path, backup)
            db_path.unlink()
    except OSError as error:
        return backup, f"No se pudo respaldar o reemplazar la base ({type(error).__name__})"
    return backup, init_db(db_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reinicia la base de telemetría.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--yes", action="store_true", help="No pedir confirmación")
    args = parser.parse_args(argv)
    if not args.yes:
        answer = input(f"Se respaldará y vaciará {args.db}. ¿Continuar? [s/N] ")
        if answer.strip().lower() not in {"s", "si", "sí", "y", "yes"}:
            print("Cancelado; no se modificó nada.")
            return 1
    backup, error = reset_database(args.db)
    if error:
        print(error, file=sys.stderr)
        return 2
    if backup:
        print(f"Respaldo: {backup}")
    print(f"Base vacía creada en {args.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
