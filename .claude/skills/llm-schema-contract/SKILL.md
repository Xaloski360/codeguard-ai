---
name: llm-schema-contract
description: Contrato técnico obligatorio para esquemas Pydantic, trazabilidad línea por línea, adaptador multi-modelo (Gemini, Groq, Ollama) y telemetría LLMOps en SQLite. Usar al crear o modificar schemas.py, audit_prompt.py, llm_router.py, verifier.py o telemetry_db.py.
---
# Contrato LLM de CodeGuard AI

## 1. `LineFinding` (core/schemas.py)
| Campo | Tipo | Regla |
|---|---|---|
| `line_start` | `int` | ≥ 1 |
| `line_end` | `int` | ≥ `line_start` (validator) |
| `severity` | `Literal["CRITICAL","HIGH","MEDIUM","LOW"]` | |
| `rule_id` | `str` | Estándar real: `B608 / CWE-89`, `E722`, `OWASP-A03` |
| `category` | `Literal["Seguridad","Calidad","Mantenibilidad","Bug Lógico"]` | |
| `vulnerable_snippet` | `str` | Líneas originales exactas (del código sanitizado) |
| `where_exact` | `str` | Función/bloque + líneas |
| `how_it_fails` | `str` | Mecanismo técnico o vector de explotación |
| `why_it_matters` | `str` | Impacto en negocio/producción |
| `learning_note` | `str` | Regla mental corta |
| `suggested_fix_snippet` | `str` | Solo el fragmento corregido |

## 2. `AuditReport`
- `summary: str` — resumen ejecutivo breve.
- `findings: list[LineFinding]`
- `full_patched_code: str` — archivo completo corregido, misma funcionalidad; secretos redactados → `os.getenv("NOMBRE")`. **Nunca** debe contener marcadores `[REDACTED_*]` ni valores reales. El esquema **acepta** un reporte con marcadores (no se pierden las tarjetas); quien los rechaza es el Quality Gate (sección 5).

El JSON Schema enviado al LLM se genera desde `AuditReport.model_json_schema()` (una sola fuente).

## 3. Adaptador unificado (core/llm_router.py)
Todo proveedor devuelve exactamente `LLMResult`:
`model_name`, `provider` (`gemini`|`groq`|`ollama`|`openai`), `latency_ms: float`, `input_tokens: int`, `output_tokens: int` (en Gemini incluye tokens de "thinking"), `estimated_cost_usd: float`, `raw_json_valid: bool`, `parsed_report: AuditReport | None`, `error: str | None`, `retries: int`, `json_cleaned: bool`.
- Parámetros fijos: `temperature=0.1`, timeout desde `.env`.
- Gemini: `response_mime_type="application/json"` + `response_schema`. Groq/Ollama: modo JSON + schema en el prompt.
- Ollama: forzar salida estructurada (`format`/`response_format` con el JSON Schema; mínimo modo JSON). Modelo por defecto `OLLAMA_MODEL=qwen2.5-coder:14b` (16 GB VRAM verificada).
- Antes de validar, limpiar envoltorios: quitar bloques ```json ... ``` y texto fuera del primer `{` / último `}` (evidencia: qwen2.5-coder:14b envolvió el JSON en ```json en prueba manual 2026-11-28). Registrar si hubo limpieza (`json_cleaned: bool`).
- Siempre validar con `AuditReport.model_validate_json`; si falla, 1 reintento; si vuelve a fallar → `raw_json_valid=False`, `parsed_report=None` (se registra, no se oculta).
- HTTP 429 / timeout / Ollama caído → `error` con mensaje en español; nunca excepción hacia la UI.

## 4. Tarifas de referencia (USD por 1M tokens, verificadas 2026-11-28)
| Modelo | Entrada | Salida | Nota |
|---|---|---|---|
| `gemini-2.5-flash` | 0.30 | 2.50 | Tarifa pagada; capa gratuita = $0 pero Google puede usar los datos para mejorar productos |
| `llama-3.3-70b-versatile` (Groq) | 0.59 | 0.79 | Tarifa on-demand; capa gratuita con límites |
| `qwen2.5-coder:*` (Ollama, `OLLAMA_MODEL`) | 0.00 | 0.00 | Local, sin salida a internet (costo eléctrico no incluido) |
| `gpt-4o-mini` (opcional) | 0.15 | 0.60 | Verificar antes de usar |

Costo = `in/1e6 * P_in + out/1e6 * P_out`. Tabla en un solo dict `PRICING` con `verified_at`.

## 5. Quality Gate (core/verifier.py) — regla anti-alucinación
`gate_passed = False` si **cualquiera**:
- `parsed_report is None` (JSON inválido),
- `full_patched_code` contiene marcadores `[REDACTED_*]` → `gate_reason = "Parche con marcadores sin reemplazar"`,
- Bandit o Ruff no corrieron, antes o después (`tool_errors` no vacío): los conteos no son fiables,
- `ast.parse` falla en el original o en `full_patched_code`,
- `after_total_issues >= before_total_issues` (total = Bandit + Ruff), salvo el caso 0→0,
- `security_issues_after > security_issues_before` (regresión).
**Caso 0→0:** si `before_total == 0`, `after_total == 0`, la sintaxis es válida y no hay `tool_errors` → `gate_passed = True`, `issues_reduced_pct = 0`, `gate_reason = "Sin hallazgos previos ni regresiones"`.
Si el "después" no es medible, `issues_after`, `security_issues_after` e `issues_reduced_pct` quedan en `None` (nunca se inventan).
Se guarda `gate_reason` explícito. Siempre se registra en SQLite, pase o falle.
Salidas: `gate_passed`, `gate_reason`, `issues_reduced_pct`, `issues_before`, `issues_after`, `syntax_valid_after`, `security_issues_before/after`, `unified_diff` (`difflib.unified_diff`).
Análisis reproducible: Ruff siempre con `--config ruff.toml`; el código auditado no puede silenciar hallazgos (`--ignore-noqa`, `--ignore-nosec`).

## 6. Telemetría SQLite (core/telemetry_db.py, `data/codeguard.db`)
Tabla `audits`: `id`, `timestamp`, `file_name`, `model_name`, `provider`, `prompt_version`, `latency_ms`, `input_tokens`, `output_tokens`, `estimated_cost_usd`, `secrets_redacted`, `raw_json_valid`, `syntax_valid_after`, `issues_before`, `issues_after`, `security_before`, `security_after`, `issues_reduced_pct`, `gate_passed`, `gate_reason`, `human_decision` (`pending`|`accepted`|`rejected`), `error`, `run_mode` (`single`|`batch`|`benchmark`).
Tabla `manual_baseline`: `id`, `file_name`, `minutes_manual`, `issues_found_manual`, `notes`, `timestamp` (evidencia Etapa 3: tiempo Antes vs. Después).
Solo `sqlite3` estándar, consultas parametrizadas (`?`), nunca f-strings en SQL.
