# CodeGuard AI (LineTrace AI)

Plataforma ligera en Python y Streamlit para auditar código Python con LLMs de forma
**segura, determinística y trazable**, como alternativa al "Shadow AI" (copiar código
propietario en chats públicos). Proyecto de la Evaluación 3 de *Aplicaciones de
Inteligencia Artificial* (INACAP, Primavera 2026).

> **Estado:** en desarrollo. Hoy existen la base del proyecto (Fase 1) y el motor local
> de seguridad y verificación (Fase 2); todavía no hay aplicación ejecutable ni llamadas
> a modelos.

## Los 4 pilares (objetivo de diseño)

1. **Seguridad:** un DLP local enmascara secretos y datos personales antes de cualquier
   llamada a la nube (el envío a modelos llega en la Fase 3).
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
| 3 | Prompt versionado, router LLM, integración del verificador, telemetría SQLite | Pendiente |
| 4 | Interfaz Streamlit (4 pestañas) y pruebas de extremo a extremo | Pendiente |

## Modelos previstos

| Modelo | Proveedor | Uso |
|---|---|---|
| `gemini-2.5-flash` | Google AI Studio | Por defecto |
| `llama-3.3-70b-versatile` | Groq | Comparación |
| `qwen2.5-coder:14b` | Ollama (local) | Código confidencial, sin salida a internet |
| `gpt-4o-mini` | OpenAI | Opcional |

El modelo local por defecto es `qwen2.5-coder:14b` (equipo con 16 GB de VRAM
verificados). El modelo 7B (`qwen2.5-coder:7b`) queda como alternativa configurable con
la variable `OLLAMA_MODEL`.

## Instalación en Windows (PowerShell)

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
| `GROQ_API_KEY` | Clave de Groq |
| `OPENAI_API_KEY` | Opcional |
| `OLLAMA_BASE_URL` | URL compatible con OpenAI (`http://localhost:11434/v1`) |
| `OLLAMA_MODEL` | Modelo local (`qwen2.5-coder:14b`) |
| `OLLAMA_NUM_CTX` | Ventana de contexto de Ollama en tokens (`16384`) |
| `GEMINI_THINKING_BUDGET` | Razonamiento de Gemini: `-1` dinámico, `0` desactivado |
| `LLM_TIMEOUT_SECONDS` | Tiempo máximo por llamada, en segundos |

Las variables de proveedores y modelos se usarán a partir de la Fase 3.
El archivo `.env` está excluido de git. Nunca escribas claves reales en el código.

## Verificación

Desde la raíz del repo, con el entorno virtual activo:

```powershell
python -m compileall -q core prompts tests samples
python -m ruff check core prompts tests
python -m bandit -q -r core prompts
python -m pytest -q
```

## Motor local (Fase 2)

| Módulo | Función | Qué hace |
|---|---|---|
| `core/dlp_scrubber.py` | `scrub_code(code)` | Reemplaza secretos, IPs privadas, correos y RUT por `[REDACTED_TIPO_N]` e informa la línea |
| `core/static_analyzer.py` | `analyze_code(code)` | `ast.parse`, Bandit y Ruff sin ejecutar el código auditado |
| `core/verifier.py` | `evaluate_quality_gate(original, parche)` | Veredicto Antes vs. Después y diff unificado |

- Ruff usa siempre `ruff.toml`; los comentarios `# noqa` y `# nosec` del código auditado
  se ignoran.
- Si una herramienta no corre, se informa en `tool_errors` y el Quality Gate no aprueba.
- El mapa para restaurar los valores redactados vive solo en memoria.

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
│   └── verifier.py         # Quality Gate determinístico
├── prompts/              # Prompts versionados (Fase 3)
├── samples/              # 5 scripts vulnerables de prueba
├── tests/                # Pruebas con pytest
├── data/                 # Base SQLite local (Fase 3); su contenido no se versiona
├── docs/                 # Plan de desarrollo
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
