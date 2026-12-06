# CLAUDE.md — CodeGuard AI (LineTrace AI)

## Propósito
Plataforma empresarial ligera (Python + Streamlit) para auditar código Python con LLMs de forma **segura, determinística y trazable**, eliminando el "Shadow AI". Evaluación 3 (30%) de *Aplicaciones de IA*, INACAP Primavera 2026.
- Modelos (nombres reales siempre desde `.env`): `gemini` = `gemini-3.5-flash` (Google AI Studio, por defecto, "calidad"), `gemini_alt` = `gemini-3.5-flash-lite` ("económico"), `groq` = `openai/gpt-oss-120b`, `ollama` = `qwen2.5-coder:14b` local (`http://localhost:11434`, modelo en `OLLAMA_MODEL`). Opcional: `gpt-4o-mini`.
- El Quality Gate no verifica comportamiento; la revisión humana es obligatoria.
- Fuente de verdad: `docs/plan_desarrollo_llm.md`. Pauta: `TerceaEvaluacionAppInteligenciaArtificial2026.docx` (local, **excluida de git**). No modificar ni borrar ninguno de los dos.
- Repo: https://github.com/Xaloski360/codeguard-ai (público, sin licencia = todos los derechos reservados). La app vive en la **raíz del repo**; todos los comandos se ejecutan desde la raíz.
- Repo público: nunca commitear `.env`, bases SQLite, el `.docx` ni claves con formato real (GitHub push protection bloquea el push).

## 4 pilares
1. **Seguridad:** DLP local (`core/dlp_scrubber.py`) antes de cualquier llamada a la nube.
2. **Determinismo:** Quality Gate `ast.parse` + `bandit` + `ruff`, antes y después del LLM.
3. **Estandarización:** salida JSON validada con Pydantic v2, mapeada a OWASP/CWE/PEP8/Bandit/Ruff.
4. **Trazabilidad:** hallazgos anclados a línea exacta (Dónde / Cómo / Por qué / Lección + diff).

## Reglas innegociables
1. Cero sobreingeniería: sin Docker obligatorio, sin microservicios, sin LangChain; persistencia solo en SQLite local (`data/`).
2. Ningún código sale a un proveedor externo sin pasar antes por `core/dlp_scrubber.py`. Nunca hardcodear claves reales: solo `.env` + `python-dotenv`.
3. Cero alucinaciones silenciosas: toda salida LLM se valida con Pydantic v2 y pasa el Quality Gate; los fallos se registran en SQLite, nunca se ocultan.
4. Código modular, tipado y explicable en una defensa técnica de 5 minutos.
5. Python compatible con 3.10+ (objetivo 3.11+ en Windows del usuario). Comandos portables (`python -m ruff`, `python -m pytest`).
6. Identificadores en inglés; UI, prompts, tarjetas y mensajes de error en español.

## Contratos y skills
- `llm-schema-contract`: obligatorio al tocar `schemas.py`, `audit_prompt.py`, `llm_router.py`, `verifier.py`, `telemetry_db.py`.
- `phase-gate-verify`: checklist de cierre de cada fase.

## Flujo obligatorio por fase (1 → 4)
1. Implementar con `@python-builder`.
2. Verificar con `@qa-runner` siguiendo `phase-gate-verify`.
3. Revisar con `@architect-reviewer` al cierre de fase (siempre en `schemas.py`, `audit_prompt.py`, `dlp_scrubber.py`).
4. **Detenerse**, reportar resultados y esperar confirmación explícita del usuario antes de la siguiente fase.

Fases: 1) estructura, README, requirements, `.env.example`, `.gitignore`, `samples/`, `core/schemas.py` · 2) `dlp_scrubber`, `static_analyzer`, `tests/` · 3) `audit_prompt`, `llm_router`, `verifier`, `telemetry_db`, CLI de prueba · 4) `app.py` (4 pestañas) + end-to-end.
