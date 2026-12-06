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
`model_name`, `provider` (`gemini`|`groq`|`ollama`|`openai`), `latency_ms: float`, `input_tokens: int`, `output_tokens: int` (incluye razonamiento: en Gemini `candidates + thoughts`; en Groq los `reasoning_tokens` van dentro de la salida, sin sumarlos dos veces), `estimated_cost_usd: float | None` (`None` si el modelo no tiene tarifa registrada), `raw_json_valid: bool`, `parsed_report: AuditReport | None`, `error: str | None`, `retries: int`, `json_cleaned: bool`.
- Entradas del router y del benchmark (4): `gemini`, `gemini_alt`, `groq`, `ollama`.
- Nombres de modelo **siempre desde `.env`**, nunca fijos en la lógica: `GEMINI_MODEL`, `GEMINI_MODEL_ALT`, `GROQ_MODEL`, `OLLAMA_MODEL`.
- Parámetros fijos: `temperature=0.1`, timeout desde `.env`. Timeout y reintentos los controla el router.
- Ningún código llega a un proveedor sin pasar por el DLP; los hallazgos enviados en el prompt tampoco pueden contener valores secretos (Bandit los cita en sus mensajes).
- **Gemini:** exclusivamente el SDK nativo `google-genai` (el endpoint compatible con OpenAI rechaza las claves `AQ.`). `response_mime_type="application/json"` + `response_schema`. Gemini 3.x usa `thinking_level` (`GEMINI_THINKING_LEVEL`, por defecto el mínimo que acepte el SDK), no `thinking_budget`. Reintentos internos del SDK desactivados (`http_options`).
- Errores en español: 401 `ACCESS_TOKEN_TYPE_UNSUPPORTED` → explicar que las claves `AQ.` solo funcionan con la API nativa de Gemini; 404 → "Modelo no disponible para esta cuenta; revisa GEMINI_MODEL" (o la variable del proveedor); 503 → "Modelo saturado temporalmente, intenta otro modelo o reintenta".
- **Groq:** cliente compatible con OpenAI. JSON Schema mode con fallback a `json_object`. `reasoning_effort` desde `GROQ_REASONING_EFFORT` (`low`) si el modelo lo acepta.
- **Ollama:** API **nativa** `/api/chat` con `format` = JSON Schema y `options.num_ctx = OLLAMA_NUM_CTX` (16384). Modelo `OLLAMA_MODEL=qwen2.5-coder:14b` (16 GB VRAM verificada).
- Antes de validar, limpiar envoltorios: quitar bloques ```json ... ``` y texto fuera del primer `{` / último `}` (evidencia: qwen2.5-coder:14b envolvió el JSON en ```json en prueba manual 2026-11-28). Registrar si hubo limpieza (`json_cleaned: bool`).
- Siempre validar con `AuditReport.model_validate_json`; si falla, 1 reintento; si vuelve a fallar → `raw_json_valid=False`, `parsed_report=None` (se registra, no se oculta).
- HTTP 429 (reintento con espera) / timeout / Ollama caído → `error` con mensaje en español; nunca excepción hacia la UI.

### Prompt (prompts/audit_prompt.py)
`PROMPT_VERSION = "v1.0"`, en español. Recibe el código sanitizado con líneas numeradas, los hallazgos de Bandit/Ruff con su línea y el JSON Schema. `full_patched_code` va **sin** números de línea, con secretos → `os.getenv` y las mismas funciones y firmas.

### Anclaje de hallazgos (determinístico)
Por cada `LineFinding`: `anchor_verified: bool` = `vulnerable_snippet` (ignorando espacios) aparece en las líneas `line_start..line_end` del código sanitizado. No forma parte del esquema que llena el LLM. Por auditoría: `anchor_accuracy_pct` (`None` si no hay hallazgos).

## 4. Tarifas de referencia (USD por 1M tokens, verificadas 2026-11-28)
| Entrada del router | Modelo (variable) | Entrada | Salida | Nota |
|---|---|---|---|---|
| `gemini` | `gemini-3.5-flash` (`GEMINI_MODEL`) | 1.50 | 9.00 | Por defecto, "calidad". En capa gratuita = $0, pero Google puede usar los datos |
| `gemini_alt` | `gemini-3.5-flash-lite` (`GEMINI_MODEL_ALT`) | 0.30 | 2.50 | "Económico": en samples/04 el gate lo rechazó 3 veces (prueba real 28-nov) |
| `groq` | `openai/gpt-oss-120b` (`GROQ_MODEL`) | 0.15 | 0.60 | Open-weights de OpenAI; capa gratuita con límites |
| `ollama` | `qwen2.5-coder:14b` (`OLLAMA_MODEL`) | 0.00 | 0.00 | Local, sin salida a internet (costo eléctrico no incluido) |
| (futuro) | `gpt-4o-mini` | 0.15 | 0.60 | Verificar antes de usar |

Probado con las claves del proyecto el 2026-11-28: `gemini-2.5-flash` da 404 a usuarios nuevos y `llama-3.3-70b-versatile` da 404 en Groq (ya no existe).
Costo = `in/1e6 * P_in + out/1e6 * P_out`. Tabla en un solo dict `PRICING` con `verified_at`.

## 5. Quality Gate (core/verifier.py) — regla anti-alucinación
`gate_passed = False` si **cualquiera**:
- `parsed_report is None` (JSON inválido),
- `full_patched_code` contiene cualquier variante de marcador (regex sin distinguir mayúsculas: `\[REDACTED`, `<REDACTED`, `REDACTED_`) → `gate_reason = "Parche con marcadores sin reemplazar"`,
- Bandit o Ruff no corrieron, antes o después (`tool_errors` no vacío): los conteos no son fiables,
- `ast.parse` falla en el original o en `full_patched_code`,
- **conservación** (vía `ast`): falta una función o clase del original, cambian sus parámetros, o quedan menos del 50 % de las sentencias → `gate_reason = "El parche elimina funcionalidad: <detalle>"`,
- `after_total_issues >= before_total_issues` (total = Bandit + Ruff), salvo el caso 0→0,
- `security_issues_after > security_issues_before` (regresión).

**Caso 0→0:** si `before_total == 0`, `after_total == 0`, la sintaxis es válida, se conserva la funcionalidad y no hay `tool_errors` → `gate_passed = True`, `issues_reduced_pct = 0`, `gate_reason = "Sin hallazgos previos ni regresiones"`.
Lo que no es medible queda en `None` (nunca se inventa): `issues_before` y `security_issues_before` igual que `issues_after`, `security_issues_after` e `issues_reduced_pct`.
Se guarda `gate_reason` explícito. Siempre se registra en SQLite, pase o falle.
Salidas: `gate_passed`, `gate_reason`, `issues_reduced_pct`, `issues_before`, `issues_after`, `syntax_valid_after`, `security_issues_before/after`, `unified_diff` (`difflib.unified_diff`).
Análisis reproducible: Ruff siempre con `--config ruff.toml` (`E,F,W,B,C90`, complejidad máxima 10). Bandit = seguridad, Ruff = calidad (sin doble conteo). El código auditado no puede silenciar hallazgos (`--ignore-noqa`, `--ignore-nosec`).
En UI y reportes, mostrar siempre la herramienta junto al código ("Ruff B006", "Bandit B602").

## 6. Telemetría SQLite (core/telemetry_db.py, `data/codeguard.db`)
Tabla `audits`: `id`, `timestamp`, `file_name`, `model_name`, `provider`, `prompt_version`, `latency_ms`, `input_tokens`, `output_tokens`, `estimated_cost_usd`, `secrets_redacted`, `raw_json_valid`, `json_cleaned`, `retries`, `anchor_accuracy_pct`, `syntax_valid_after`, `issues_before`, `issues_after`, `security_before`, `security_after`, `issues_reduced_pct`, `gate_passed`, `gate_reason`, `human_decision` (`pending`|`accepted`|`rejected`), `error`, `run_mode` (`single`|`batch`|`benchmark`).
Tabla `manual_baseline`: `id`, `file_name`, `minutes_manual`, `issues_found_manual`, `notes`, `timestamp` (evidencia Etapa 3: tiempo Antes vs. Después).
Los valores no medibles se guardan como NULL y los promedios los excluyen.
Solo `sqlite3` estándar, consultas parametrizadas (`?`), nunca f-strings en SQL.
