# Especificación Técnica Maestra: CodeGuard AI (Enfoque de Trazabilidad Forense y LLMOps)

> **Propósito de este documento:** Especificación técnica definitiva del proyecto para la 3ra Evaluación (30%) de *Aplicaciones de Inteligencia Artificial* (INACAP, Primavera 2026). Funciona como **fuente de verdad (Spec)** para guiar el desarrollo colaborativo con Gemini, Claude y Claude Code.
> **Alcance actual (Fase 1 - Software):** Exclusivamente diseño, desarrollo, validación y recolección de métricas del programa. La infografía, guion y video evidencia se desarrollarán la próxima semana una vez que el software esté 100% operativo.

---

## 1. Propuesta de Valor Diferenciadora (Anti-"Shadow AI")

**Pregunta clave de negocio:** *¿Por qué una empresa adoptaría esta solución si un desarrollador puede copiar y pegar su código en ChatGPT, Gemini o Claude de forma gratuita?*

En entornos profesionales, pegar código propietario en chats públicos está prohibido por riesgo de fuga de credenciales, propiedad intelectual, ausencia de control de calidad y falta de registro (fenómeno conocido como *Shadow AI*). Además, el copy-paste a ciegas no enseña al desarrollador dónde ni por qué falló.

**CodeGuard AI** resuelve este problema construyendo una **arquitectura de ingeniería, control y verificación determinística alrededor del LLM**, sustentada en **4 pilares no negociables**:

1. **Seguridad (DLP Local):** Antes de enviar un solo byte a una API externa, un motor local detecta y enmascara credenciales, API keys, contraseñas, cadenas de conexión, IPs privadas, correos y RUTs chilenos.
2. **Determinismo (Quality Gate Antes vs. Después):** El sistema nunca confía ciegamente en el LLM. Ejecuta herramientas estáticas reales (`Bandit`, `Ruff` y `ast.parse`) sobre el código original y vuelve a ejecutarlas sobre el código corregido por la IA para medir matemáticamente la reducción de errores y detectar si el modelo alucinó sintaxis inválida.
3. **Estandarización Corporativa:** El LLM está restringido mediante salidas JSON estrictas (`Pydantic` v2) y prompts versionados que auditan siempre bajo los mismos criterios técnicos (`OWASP`, `CWE`, `PEP8`, `Bandit`, `Ruff`).
4. **Trazabilidad Forense y Educativa Línea por Línea:** En lugar de devolver un bloque de texto para copiar y pegar sin entender, el sistema entrega **Tarjetas de Trazabilidad** ancladas al número de línea exacto que explican:
   * **Dónde:** Línea de inicio y fin, función y fragmento exacto afectado.
   * **Cómo:** Mecánica técnica del error o vector de explotación.
   * **Por qué:** Impacto real en seguridad, producción o mantenibilidad.
   * **Lección aprendida + Diff mínimo:** Regla breve para que el desarrollador comprenda el error y decida de forma informada (*Human-in-the-Loop*).

---

## 2. Alineación Directa con la Rúbrica de Evaluación

Cada componente del software genera evidencia directa y verificable para las 3 etapas y criterios de la pauta (3.1.1, 3.1.2, 3.1.3, 3.1.4 y 2.1.3):

| Etapa / Responsable | Exigencias de la Evaluación | Evidencia generada por CodeGuard AI |
| :--- | :--- | :--- |
| **Etapa 1** (Viabilidad, Ética, Legal, Costos y Operación) | Privacidad, protección de datos, consumo de tokens, costos, alternativas gratuitas/pagadas, seguridad y supervisión humana. | • **DLP Scrubber local:** Cuenta e informa exactamente qué secretos fueron bloqueados antes de salir a la nube.<br>• **FinOps en vivo:** Calcula tokens de entrada/salida y costo real en USD por archivo.<br>• **Opción On-Premise (Ollama):** Demuestra cómo procesar código confidencial con privacidad $100\%$ local y costo $\$0$.<br>• **Supervisión Humana (HITL):** El usuario audita las tarjetas y decide aprobar o rechazar el parche. |
| **Etapa 2** (Selección y Fundamentación Técnica del LLM) | Comparar $\ge 3$ modelos (capacidades, costos, ventana de contexto, latencia, alucinaciones, API/SDK, parámetros). | • **Router Multi-Modelo:** Interfaz unificada para 4 modelos reales con parámetros controlados ($T = 0.1$, salida estructurada).<br>• **Pestaña Benchmark:** Ejecuta el mismo código en los 4 modelos y genera tabla + gráficos de latencia ($ms$), tokens, costo ($\$USD$), tasa de éxito del Quality Gate y reducción de fallos. |
| **Etapa 3** (Implementación Práctica y Mejora Verificable) | Código fuente, prompts, configuración, pruebas, demo en vivo y métricas objetivas **Antes vs. Después**. | • **Quality Gate Determinístico:** Reporta métricas exactas de `Bandit` (seguridad), `Ruff` (calidad) y `AST` (validez sintáctica) antes y después.<br>• **Auditoría por Lotes (Batch):** Procesa múltiples archivos automáticamente (imposible de hacer eficientemente en un chat manual) y exporta CSV.<br>• **Telemetría LLMOps (SQLite):** Historial persistente de todas las auditorías (Criterio 3.1.4). |

---

## 3. Arquitectura Técnica Simplificada ("Simple en Código, Sólida en Ingeniería")

Se evita deliberadamente la sobre-ingeniería (sin microservicios, sin Docker obligatorio, sin LangChain ni bases de datos externas). Todo corre en un proyecto modular en **Python 3.11+**.

### Stack Tecnológico
* **Lenguaje:** Python 3.11+
* **Interfaz Web:** `Streamlit` (4 pestañas interactivas).
* **Validación Estricta:** `Pydantic` v2 (esquemas de salida estructurada).
* **Análisis Determinístico:** `bandit` (seguridad), `ruff` (calidad/linting y complejidad ciclomática, según `ruff.toml`), `ast` (sintaxis nativa) y `difflib` (generación de *diffs* unificados).
* **Visualización y Datos:** `sqlite3` (telemetría local), `pandas` y `plotly`.
* **Gestión de Credenciales:** `python-dotenv` (solo desde `.env`, nunca hardcodeadas).

### Selección de Modelos LLM (Adaptador Unificado, 4 entradas)
Los nombres de modelo se leen siempre desde `.env`. Probado con las claves del proyecto el 28-nov-2026: `gemini-2.5-flash` da 404 a usuarios nuevos y `llama-3.3-70b-versatile` ya no existe en Groq. Tarifas en USD por 1M de tokens (entrada / salida).
1. **Gemini 3.5 Flash** (`GEMINI_MODEL=gemini-3.5-flash`, $\$1.50$ / $\$9.00$): modelo por defecto ("calidad"), vía SDK nativo `google-genai` con *Structured Outputs*.
2. **Gemini 3.5 Flash-Lite** (`GEMINI_MODEL_ALT=gemini-3.5-flash-lite`, $\$0.30$ / $\$2.50$): modo "económico".
3. **GPT-OSS 120B en Groq** (`GROQ_MODEL=openai/gpt-oss-120b`, $\$0.15$ / $\$0.60$): modelo *open-weights* de OpenAI en inferencia rápida, con esfuerzo de razonamiento bajo.
4. **`qwen2.5-coder:14b` Local** (API nativa de `Ollama`, `http://localhost:11434/api/chat`): alternativa $100\%$ privada *on-premise* (costo $\$0$ por token). *(`gpt-4o-mini` queda como opción futura.)*

#### Decisión de modelo (prueba real 28-nov, samples/04)
Se ejecutó el mismo archivo (`samples/04_broken_exceptions_batch.py`) con las dos variantes de Gemini 3.5:

| Modelo | Quality Gate | Hallazgos | Seguridad | Anclaje | Latencia | Costo |
|---|---|---|---|---|---|---|
| `gemini-3.5-flash-lite` | RECHAZADO 3 veces (último intento: parche con error de sintaxis) | n/a | n/a | 88,9 % | n/a | n/a |
| `gemini-3.5-flash` | APROBADO | 9 → 0 | 3 → 0 | 100 % | 15 s | ~US$0,036 |

Decisión: `gemini-3.5-flash` es el modelo por defecto ("calidad") y `gemini-3.5-flash-lite` queda como "económico". El Quality Gate no verifica comportamiento: un parche aprobado igualmente requiere revisión humana.

### Flujo de Ejecución (Pipeline Determinístico)

```text
[Código Python Usuario / Lote de Archivos]
                    |
                    v
[1. DLP Scrubber Local] ---> Detecta y enmascara secretos/PII con línea exacta
                    |
                    v
[2. Analizador Estático "ANTES"] ---> Ejecuta AST + Bandit + Ruff (Línea Base)
                    |
                    v
[3. LLM Router (T = 0.1)] ---> Envía código sanitizado + hallazgos base + Schema Pydantic
                    |
                    v
[4. Quality Gate "DESPUÉS"] ---> Re-ejecuta AST + Bandit + Ruff sobre el parche + Unified Diff
                    |
                    v
[5. Telemetría LLMOps (SQLite)] ---> Registra tokens, costo ($USD), latencia (ms), % mejora, Gate Pass/Fail
                    |
                    v
[6. UI Streamlit (HITL)] ---> Tarjetas Línea a Línea (Dónde/Cómo/Por qué) + Diff + Reporte Exportable
```

### Estructura de Carpetas del Proyecto

```text
codeguard-ai/
├── app.py                        # Interfaz Streamlit (4 pestañas)
├── requirements.txt              # Dependencias exactas
├── .env.example                  # Plantilla de variables de entorno
├── core/
│   ├── __init__.py
│   ├── schemas.py                # Modelos Pydantic (LineFinding, AuditReport, StaticMetrics)
│   ├── dlp_scrubber.py           # Motor DLP local reversible (secretos, IPs, emails, RUT)
│   ├── static_analyzer.py        # Wrapper subprocess para Bandit, Ruff y ast.parse
│   ├── llm_router.py             # Adaptador unificado para 4 modelos + cálculo tokens/costo/latencia
│   ├── verifier.py               # Quality Gate Antes/Después + generador de Unified Diff
│   └── telemetry_db.py           # Persistencia SQLite para trazabilidad histórica y FinOps
├── prompts/
│   └── audit_prompt.py           # Prompts versionados (v1.0) anclados a líneas y reglas reales
├── samples/                      # 5 scripts Python realistas con vulnerabilidades controladas
│   ├── 01_sql_injection_auth.py
│   ├── 02_hardcoded_secrets_etl.py
│   ├── 03_unsafe_eval_api.py
│   ├── 04_broken_exceptions_batch.py
│   └── 05_path_traversal_files.py
└── tests/
    └── test_core.py              # Pruebas unitarias de DLP, analizador estático y Quality Gate
```

---

## 4. Especificación de Salida Trazable (`LineFinding`)

Para garantizar que el usuario comprenda exactamente su error y aprenda, cada hallazgo devuelto por el LLM debe cumplir estrictamente con este esquema `Pydantic`:

* `line_start` / `line_end` (`int`): Ubicación exacta en el archivo.
* `severity` (`CRITICAL | HIGH | MEDIUM | LOW`): Nivel de criticidad.
* `rule_id` (`str`): Estándar técnico asociado (ej. `B608 / CWE-89`, `OWASP-A03`, `E722`).
* `category` (`Seguridad | Calidad | Mantenibilidad | Bug Lógico`).
* `vulnerable_snippet` (`str`): Fragmento original exacto.
* `where_exact` (`str`): Ubicación precisa (archivo/función/línea).
* `how_it_fails` (`str`): Explicación técnica de la falla o vector de ataque.
* `why_it_matters` (`str`): Impacto operativo, legal o de negocio.
* `learning_note` (`str`): Regla práctica corta para evitar repetir el error.
* `suggested_fix_snippet` (`str`): Corrección mínima puntual.

---

## 5. Diseño de Métricas y Experimento (Evidencia Etapa 2 y 3)

Sobre los 5 archivos controlados en `samples/`, el sistema medirá y registrará automáticamente:
1. **Reducción de Vulnerabilidades y Fallos ($\Delta$):** Comparación de hallazgos de `Bandit` y `Ruff` antes vs. después.
2. **Tasa de Aprobación del Quality Gate (%):** Porcentaje de ejecuciones donde el código generado compila en `ast.parse()`, conserva funciones, clases, parámetros y al menos el 50 % de las sentencias, **y** reduce estrictamente el total de problemas sin introducir regresiones (excepción: caso 0→0).
3. **Latencia de Inferencia ($ms$):** Tiempo total de respuesta por modelo.
4. **Costo Unitario ($\$USD$):**
   $$\text{Costo} = \left(\frac{\text{Tokens Entrada}}{10^6} \times P_{\text{in}}\right) + \left(\frac{\text{Tokens Salida}}{10^6} \times P_{\text{out}}\right)$$
5. **Productividad (Antes vs. Después):** Tiempo cronometrado de auditoría y corrección manual de 2 archivos de `samples/` frente al tiempo asistido con `CodeGuard AI` + revisión humana.

---

## 6. Plan de Ejecución por Fases (Desarrollo Asistido por IA)

Trabajaremos en **4 fases técnicas verificables** (meta: software terminado en 5 a 7 días, dejando la semana siguiente libre para la presentación y video del 10 de diciembre):

* **Fase 1 — Base y Contratos de Datos:** Estructura de carpetas, `requirements.txt`, `.env.example`, los 5 scripts de prueba en `samples/` y `core/schemas.py`.
* **Fase 2 — Seguridad y Determinismo Local:** `core/dlp_scrubber.py`, `core/static_analyzer.py` (Bandit + Ruff + AST) y pruebas unitarias en `tests/test_core.py` para verificar que el motor local funciona sin depender aún de APIs.
* **Fase 3 — Motor Multi-LLM, Verificador y Telemetría:** `prompts/audit_prompt.py`, `core/llm_router.py`, `core/verifier.py`, `core/telemetry_db.py` y un script de prueba CLI para validar JSON estructurado, Quality Gate y guardado en SQLite.
* **Fase 4 — Interfaz Streamlit (4 Pestañas) y Benchmark:** Construcción de `app.py` con:
  1. *Auditoría Trazable* (DLP + Tarjetas Dónde/Cómo/Por qué + Diff + Quality Gate).
  2. *Auditoría por Lotes (Batch)* + exportación CSV.
  3. *Benchmark Multi-Modelo* (comparativa visual de los 4 modelos con Plotly).
  4. *Gobernanza y Telemetría LLMOps* (histórico desde SQLite).

---

## 7. Reglas de Ingeniería para Agentes IA (Claude / Claude Code / Gemini)

1. **Principio KISS y Código Defendible:** El código debe ser claro, bien tipado (Type Hints) y fácil de explicar oralmente por estudiantes en una defensa técnica de 5 minutos. No usar frameworks pesados innecesarios (no LangChain).
2. **Cero Alucinaciones Silenciosas:** Si un modelo entrega código con error de sintaxis o sin mejora verificable, `verifier.py` debe marcar `gate_passed = False` y mostrar la causa exacta en pantalla y en SQLite.
3. **Resiliencia ante Demos en Vivo:** Manejar explícitamente timeouts, errores de red, límites de tasa (`HTTP 429`) y falta de Ollama local sin que la app se caiga.
4. **Idioma:** Nombres de archivos, clases, variables y funciones en inglés técnico estándar; interfaz de usuario, prompts, tarjetas de trazabilidad y mensajes de error en **español**.