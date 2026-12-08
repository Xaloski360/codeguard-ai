# CodeGuard AI (LineTrace AI)

Plataforma ligera en Python y Streamlit para auditar código Python con LLMs de forma
**segura, determinística y trazable**, como alternativa al "Shadow AI" (copiar código
propietario en chats públicos). Proyecto de la Evaluación 3 de *Aplicaciones de
Inteligencia Artificial* (INACAP, Primavera 2026).

> **Estado:** v1.0 terminada (Fases 1 a 5b). Arquitectura en
> [`docs/arquitectura.md`](docs/arquitectura.md).

## Los 4 pilares (objetivo de diseño)

1. **Seguridad:** un DLP local enmascara secretos y datos personales antes de cualquier
   llamada a un modelo (el router solo acepta la salida del DLP).
2. **Determinismo:** un Quality Gate con `ast.parse`, `bandit` y `ruff` compara el
   código original con un código corregido.
3. **Estandarización:** salida JSON validada con Pydantic v2 y mapeada a
   OWASP / CWE / PEP8 / Bandit / Ruff.
4. **Trazabilidad:** hallazgos anclados a la línea exacta (Dónde, Cómo, Por qué, Lección
   y diff).

## Estado de las fases

| Fase | Contenido | Estado |
|---|---|---|
| 1 | Estructura, dependencias, `.env.example`, `samples/`, `core/schemas.py` | Implementada |
| 2 | DLP local, analizador estático, Quality Gate determinístico y pruebas | Implementada |
| 3 | Prompt versionado, router de 4 modelos, Quality Gate de conservación, telemetría SQLite y CLI | Implementada |
| 4 | Interfaz Streamlit (4 pestañas), benchmark, reset de la base y pruebas | Implementada |
| 5 | Pulido visual del frontend y correcciones de la prueba funcional | Implementada |
| 5b | Rediseño con estilo corporativo, tema claro/oscuro, tablas con coma decimal y menú de Streamlit | Implementada |

## Modelos

| Entrada | Variable | Modelo de la plantilla | USD por 1M tokens (entrada / salida) |
|---|---|---|---|
| `gemini` ("calidad", por defecto) | `GEMINI_MODEL` | `gemini-3.5-flash` | 1.50 / 9.00 |
| `gemini_alt` ("económico") | `GEMINI_MODEL_ALT` | `gemini-3.5-flash-lite` | 0.30 / 2.50 |
| `groq` | `GROQ_MODEL` | `openai/gpt-oss-120b` | 0.15 / 0.60 |
| `ollama` | `OLLAMA_MODEL` | `qwen2.5-coder:14b` (local) | 0 / 0 (sin contar electricidad) |

Tarifas de referencia verificadas el 2026-11-28 (`PRICING` en `core/llm_router.py`). El
costo es una estimación; un modelo sin tarifa registrada se informa sin costo. En la capa
gratuita no se cobra, pero el proveedor puede usar los datos enviados. `gpt-4o-mini` queda
como opción futura (sin integración).

El modelo 7B (`qwen2.5-coder:7b`) queda como alternativa configurable con `OLLAMA_MODEL`.

## Instalación en Windows (PowerShell)

Primero clona el repositorio y entra en su carpeta:

```powershell
git clone https://github.com/Xaloski360/codeguard-ai.git
cd codeguard-ai
```

> Cada integrante usa sus propias claves en `.env`; nunca compartir claves.

Requiere Python 3.10 o superior (recomendado 3.11+). Desde la raíz del repo:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Si PowerShell bloquea la activación, ejecuta antes en esa sesión:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`.

Para el modelo local (opcional), instala [Ollama](https://ollama.com) y descarga:

```powershell
ollama pull qwen2.5-coder:14b
```

## Configuración con `.env`

```powershell
Copy-Item .env.example .env
```

| Variable | Descripción |
|---|---|
| `GEMINI_API_KEY` | Clave de Google AI Studio |
| `GEMINI_MODEL`, `GEMINI_MODEL_ALT` | Modelos Gemini (obligatorias para sus entradas) |
| `GEMINI_THINKING_LEVEL` | `MINIMAL`, `LOW`, `MEDIUM`, `HIGH`; vacío = el mínimo que acepte el modelo |
| `GROQ_API_KEY`, `GROQ_MODEL` | Clave y modelo de Groq |
| `GROQ_REASONING_EFFORT` | Esfuerzo de razonamiento (`low`) |
| `OPENAI_API_KEY` | Opcional, aún sin uso |
| `OLLAMA_BASE_URL` | Servidor local (`http://localhost:11434/v1`; se usa la API nativa) |
| `OLLAMA_MODEL` | Modelo local (obligatoria para su entrada) |
| `OLLAMA_NUM_CTX` | Ventana de contexto de Ollama en tokens (`16384`) |
| `LLM_TIMEOUT_SECONDS` | Tiempo máximo por llamada, en segundos |

Los nombres de modelo no tienen valor de respaldo en el código: si falta la variable, la
auditoría informa el error. Las variables del proceso tienen prioridad sobre `.env`. Si ya
tenías un `.env`, agrega las variables nuevas de `.env.example`.
El archivo `.env` está excluido de git. Nunca escribas claves reales en el código.

## Auditar un archivo (CLI)

```powershell
python scripts/run_audit.py --model gemini --file samples/02_hardcoded_secrets_etl.py
```

`--model` acepta `gemini`, `gemini_alt`, `groq` u `ollama`. Muestra lo redactado, los
hallazgos antes y después, los hallazgos del modelo con su anclaje, el veredicto, tokens,
costo, latencia y el id guardado en `data/codeguard.db`. Código de salida: `0` el modelo
entregó un reporte válido (aunque el gate lo rechace), `1` no lo entregó, `2` fallo local.

## Ejecutar la interfaz

```powershell
streamlit run app.py
```

Pestañas: auditoría trazable (DLP, confirmación, tarjetas, diff, tablero Antes vs. Después,
Aceptar/Rechazar, reportes JSON y Markdown), auditoría por lotes, benchmark multi-modelo y
gobernanza LLMOps (historial, totales y línea base manual). La barra lateral indica si cada
clave está configurada (sin mostrarla) y si Ollama está en línea; un modelo no disponible
queda deshabilitado. Variable opcional `CODEGUARD_DB_PATH` para usar otra base SQLite.

## Benchmark por consola

```powershell
python scripts/run_benchmark.py --pause 5
python scripts/run_benchmark.py --models gemini groq --files samples/01_sql_injection_auth.py
```

Usa los archivos de `samples/` por defecto, omite (con aviso) los modelos no disponibles y
guarda un CSV con fecha en `docs/evidencia/`.

## Reiniciar la base de telemetría

```powershell
python scripts/reset_db.py          # pide confirmación
python scripts/reset_db.py --yes    # sin preguntar
python scripts/reset_db.py --db ruta/de/prueba.db
```

Respalda `data/codeguard.db` como `data/codeguard_YYYYMMDD_HHMMSS.db.bak` y crea una base
vacía con el esquema. Las bases y los respaldos están ignorados por git.

## Verificación

Desde la raíz del repo, con el entorno virtual activo:

```powershell
python -m compileall -q core prompts scripts tests samples ui app.py
python -m ruff check core prompts scripts tests ui app.py
python -m bandit -q -r core prompts scripts ui app.py
python -m pytest -q
```

Las pruebas no usan la red ni el archivo `.env`: los proveedores se simulan.

## Cómo funciona

`core/pipeline.py` (`run_audit`) encadena: DLP → análisis "antes" → prompt → modelo →
Quality Gate → anclaje → SQLite.

| Módulo | Qué hace |
|---|---|
| `core/dlp_scrubber.py` | Reemplaza secretos, IPs privadas, correos y RUT por `[REDACTED_TIPO_N]` |
| `core/static_analyzer.py` | `ast.parse`, Bandit (seguridad) y Ruff (calidad) sin ejecutar el código |
| `prompts/audit_prompt.py` | Prompt `v1.0`: código sanitizado y numerado, hallazgos y JSON Schema |
| `core/llm_router.py`, `llm_providers.py` | 4 entradas, un `LLMResult`; limpieza y validación del JSON, 1 reintento, espera ante 429, errores en español |
| `core/verifier.py`, `conservation.py` | Veredicto Antes vs. Después y diff |
| `core/anchoring.py` | Comprueba que cada hallazgo cite líneas reales |
| `core/telemetry_db.py` | Métricas en SQLite; lo no medible queda en NULL |

El Quality Gate rechaza el parche si el JSON no es válido, quedan marcadores `REDACTED`,
hay errores de sintaxis, Bandit o Ruff no corrieron, falta una función o clase (o cambian
sus parámetros), quedan menos del 50 % de las sentencias, no bajan los hallazgos (salvo
0→0) o suben los de Bandit.

- Los conteos "antes" se miden localmente sobre el original; el modelo, el diff y el
  anclaje usan el código sanitizado.
- Ruff usa siempre `ruff.toml` (`E,F,W,B,C90`, complejidad máxima 10); los comentarios
  `# noqa` y `# nosec` del código auditado se ignoran.
- Las reglas se muestran con su herramienta ("Ruff B006", "Bandit B602").
- SQLite no guarda código, parches ni diffs.
- `latency_ms` es la latencia observada, también en fallos (p. ej. un 504); queda en NULL
  solo si no se llamó al modelo. Tokens y costo quedan en NULL si el proveedor no los
  informó. El resumen muestra el total de auditorías y `calls_measured` (con tokens), para
  no confundir fallos de configuración con fallos del modelo.
- Pasado el doble de `LLM_TIMEOUT_SECONDS` no se inician más esperas ni reintentos (una
  llamada ya iniciada puede terminar después).

### Limitaciones de la auditoría

- El Quality Gate **no verifica el comportamiento**: un parche aprobado puede cambiar la
  lógica o dejar problemas. Siempre requiere revisión humana.
- La conservación compara nombres, parámetros y cantidad de sentencias, no su contenido.
- Los valores por defecto de los parámetros (y de llamadas como `os.getenv`) pueden cambiar
  o desaparecer sin que el gate lo rechace.
- Cambios de lógica pasan el gate si bajan los hallazgos (p. ej. un `assert` convertido en
  `return False`, o un `except` que sigue ignorando el error).
- Si `OLLAMA_BASE_URL` apunta a otro equipo, la auditoría deja de ser local: el código
  sanitizado sale por la red.
- El anclaje solo ignora espacios: si el modelo cambia comillas u omite texto, el hallazgo
  figura como no anclado.
- Los modelos no son determinísticos: dos ejecuciones pueden dar resultados distintos o
  entregar JSON o código inválido (queda registrado).
- Los intentos que el proveedor rechaza sin informar tokens no suman costo.
- El tamaño de contexto de Ollama se estima por caracteres.

### Limitaciones del DLP

Es un filtro por patrones y nombres, no una garantía: revisa el resultado antes de enviar
código sensible.

No detecta, o detecta solo en parte:

- secretos sin prefijo conocido en variables con nombres neutros (incluido `key` a secas o
  `tokens = [...]`);
- asignaciones múltiples (`user, password = "a", "b"`); en listas y tuplas se detiene en el
  primer elemento que no sea un texto;
- literales dentro de llamadas (`password = decode("...")`) y secretos armados con
  f-strings o por partes;
- nombres terminados en `key` cuyo valor tenga menos de 16 caracteres, espacios, `{`, `:`
  o `/`, o no combine letras y dígitos (afecta a base64 estándar con `/`);
- cadenas de conexión fuera de un literal o con otras claves; sin `;` al final, un valor con
  espacios se corta en el primero; valores con forma de referencia (`{abc}`, `$x`, `:x`,
  `a.b`) se omiten;
- URLs cuya clave empiece con dígitos seguidos de `/` (se leen como puerto), combine `@` y
  `/` de forma ambigua, tenga espacios o comillas, o supere 256 caracteres;
- frases (dos o más espacios) como valor en un diccionario, valores de menos de 3
  caracteres, iguales al nombre de su variable o con forma de plantilla;
- repeticiones de claves cortas o que sean una palabra simple (solo se redacta donde se
  asignan);
- llaves PGP sin cierre con cabeceras, o bloques de llave de más de 16 KB sin líneas base64
  continuas;
- claves de Google `AQ.` de menos de 30 caracteres que no estén entre comillas ni tras `=`
  y cuyo nombre de variable no delate un secreto;
- IPv6, IPs públicas, teléfonos, nombres de personas y direcciones.

Falsos positivos posibles: rangos de red como `"10.0.0.0/8"`, ejemplos en comentarios,
identificadores largos con dígitos en variables `*_key`, y `a@b.data` sin espacios (producto
de matrices), que además puede romper la sintaxis. Entradas patológicas (miles de comillas
y barras invertidas alternadas) tardan de forma cuadrática.

## Estructura

```text
.
├── core/
│   ├── schemas.py          # Contratos de datos Pydantic v2
│   ├── dlp_scrubber.py     # DLP local reversible
│   ├── static_analyzer.py  # AST + Bandit + Ruff
│   ├── llm_router.py       # Reintentos, validación y costos
│   ├── llm_providers.py    # Gemini, Groq y Ollama
│   ├── llm_errors.py       # Errores en español
│   ├── verifier.py         # Quality Gate determinístico
│   ├── conservation.py     # Funciones, clases y parámetros conservados
│   ├── anchoring.py        # Anclaje de hallazgos
│   ├── pipeline.py         # Orquestación única (prepare_audit / run_prepared)
│   ├── batch.py            # Lotes y benchmark
│   ├── reports.py          # Reportes JSON/Markdown, CSV y resumen de benchmark
│   ├── governance.py       # Métricas de gobernanza
│   ├── availability.py     # Estado de claves y de Ollama
│   └── telemetry_db.py     # SQLite
├── app.py                # Interfaz Streamlit
├── ui/                   # Pestañas de la interfaz
├── prompts/              # Prompt versionado
├── scripts/              # CLI: run_audit, run_benchmark, reset_db
├── samples/              # 5 scripts vulnerables de prueba
├── tests/                # Pruebas con pytest
├── data/                 # Base SQLite local; su contenido no se versiona
├── docs/                 # Plan, arquitectura y evidencia (CSV de benchmark)
├── .env.example
├── pytest.ini
├── requirements.txt
└── ruff.toml             # Reglas de Ruff para el analizador y nuestro código
```

## Advertencia sobre `samples/`

Los archivos de `samples/` son **vulnerables a propósito** (inyección SQL, secretos en el
código, `eval`, excepciones mal manejadas, path traversal) y sirven solo como material de
auditoría. **No los ejecutes ni reutilices su código.** Las credenciales y los datos
personales que contienen son ficticios.

## Derechos

Todos los derechos reservados. Este repositorio es público con fines académicos y no
incluye licencia de uso, copia, modificación ni distribución.
