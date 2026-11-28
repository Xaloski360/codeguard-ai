---
name: phase-gate-verify
description: Checklist ejecutable de cierre de fase para validar sintaxis, tests, calidad estática y seguridad antes de avanzar a la siguiente fase. Ejecutar desde la raíz del repo.
---
# Cierre de fase — ejecutar en orden desde la raíz del repo
Usa solo las rutas que existan en la fase actual (omite `app.py` si aún no existe).

1. **Sintaxis** (todo el código, incluido `samples/`: sus errores son de seguridad, no de sintaxis):
   `python -m compileall -q core prompts tests samples app.py`
2. **Calidad y seguridad de NUESTRO código** (excluye `samples/`, que tiene fallas intencionales):
   `python -m ruff check core prompts app.py`
   `python -m bandit -q -r core prompts app.py`
   Aceptable solo con `# nosec <ID>` justificado.
3. **Tests:** `python -m pytest -q` (o el script de verificación de la fase).
4. **Secretos:**
   - `.gitignore` incluye `.env`, `*.db`, `*.docx` y `.venv/`; `git ls-files` no muestra ninguno de ellos.
   - Búsqueda de claves fuera de `samples/` y `tests/`:
     `grep -rEn "(AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})" --include=*.py --include=*.md --include=*.toml --include=*.txt . | grep -vE "samples/|tests/|\.venv/|\.claude/"` → debe salir vacío.
   - En `samples/` todo secreto debe contener `FAKE` o `DUMMY`.
5. **Veredicto** (máx. 10 líneas): tabla `Paso | PASS/FAIL | detalle` y una línea final `LISTA PARA REVISIÓN` o `BLOQUEADA`.
