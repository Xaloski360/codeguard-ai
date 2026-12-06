# Arquitectura de CodeGuard AI

```mermaid
flowchart LR
    U[Código Python] --> D[DLP local<br/>dlp_scrubber]
    D --> A[Análisis Antes<br/>ast + Bandit + Ruff]
    D -->|solo código sanitizado| L[Router LLM<br/>Gemini / Groq / Ollama]
    A --> L
    L --> G[Quality Gate<br/>ast + Bandit + Ruff + conservación]
    G --> S[(SQLite<br/>data/codeguard.db)]
    S --> UI[Streamlit<br/>4 pestañas]
    G --> UI
```

En la interfaz, el paso DLP se muestra y requiere confirmación: nada sale hacia el modelo
hasta pulsar "Confirmar envío al modelo". Los resultados quedan en `st.session_state`, así
que un rerun de Streamlit nunca repite la llamada al modelo.

## Qué hace cada archivo

| Archivo | Responsabilidad |
|---|---|
| `core/dlp_scrubber.py` | Redacta secretos, IP privadas, correos y RUT antes de cualquier envío |
| `core/static_analyzer.py` | `ast.parse`, Bandit (seguridad) y Ruff (calidad) con `ruff.toml` |
| `prompts/audit_prompt.py` | Prompt versionado en español (código numerado, hallazgos, JSON Schema) |
| `core/schemas.py` | Contratos Pydantic v2 (`AuditReport`, `LineFinding`, `LLMResult`...) |
| `core/llm_router.py`, `core/llm_providers.py`, `core/llm_errors.py` | 4 entradas, un `LLMResult`; reintentos, 429, JSON inválido, errores en español |
| `core/verifier.py`, `core/conservation.py` | Quality Gate Antes vs. Después y diff |
| `core/anchoring.py` | Verifica que cada hallazgo cite líneas reales |
| `core/pipeline.py` | `prepare_audit` (DLP + Antes) y `run_prepared` / `run_audit` (modelo, gate, SQLite) |
| `core/batch.py` | Varios archivos y modelos con pausa (lotes, benchmark, CLI) |
| `core/reports.py`, `core/governance.py` | Reportes JSON/Markdown, CSV, resumen de benchmark y métricas de gobernanza |
| `core/availability.py` | Estado de claves (sí/no) y de Ollama, sin mostrar valores |
| `core/telemetry_db.py` | SQLite: auditorías, decisión humana y línea base manual |
| `app.py`, `ui/` | Interfaz Streamlit delgada: solo presentación |
| `scripts/` | `run_audit.py`, `run_benchmark.py`, `reset_db.py` |

## Relación con los 4 pilares

1. **Seguridad:** el DLP corre primero y el router rechaza todo lo que no salió de él.
2. **Determinismo:** el Quality Gate usa `ast`, Bandit y Ruff antes y después del modelo.
3. **Estandarización:** toda salida del modelo se valida con Pydantic v2; si no es JSON válido
   se reintenta una vez y el fallo se registra.
4. **Trazabilidad:** cada hallazgo indica líneas, se verifica su anclaje y la auditoría
   completa queda en SQLite (sin código ni parches).

## Limitación importante

El Quality Gate **no verifica comportamiento**: un parche aprobado puede cambiar la lógica.
Revisa siempre el parche antes de aceptarlo.
