# CodeGuard AI (LineTrace AI)

Plataforma ligera en Python y Streamlit para auditar código Python con LLMs de forma
**segura, determinística y trazable**, como alternativa al "Shadow AI" (copiar código
propietario en chats públicos). Proyecto de la Evaluación 3 de *Aplicaciones de
Inteligencia Artificial* (INACAP, Primavera 2026).

> **Estado:** en desarrollo. Hoy existe solo la base del proyecto (Fase 1); todavía no
> hay aplicación ejecutable ni llamadas a modelos.

## Los 4 pilares (objetivo de diseño)

1. **Seguridad:** un DLP local enmascarará secretos y datos personales antes de cualquier
   llamada a la nube.
2. **Determinismo:** un Quality Gate con `ast.parse`, `bandit` y `ruff` comparará el
   código antes y después del LLM.
3. **Estandarización:** salida JSON validada con Pydantic v2 y mapeada a
   OWASP / CWE / PEP8 / Bandit / Ruff.
4. **Trazabilidad:** hallazgos anclados a la línea exacta (Dónde, Cómo, Por qué, Lección
   y diff).

## Estado de las fases

| Fase | Contenido | Estado |
|---|---|---|
| 1 | Estructura, dependencias, `.env.example`, `samples/`, `core/schemas.py` | Implementada |
| 2 | DLP local, analizador estático y pruebas | Pendiente |
| 3 | Prompt versionado, router LLM, verificador, telemetría SQLite | Pendiente |
| 4 | Interfaz Streamlit (4 pestañas) y pruebas de extremo a extremo | Pendiente |

## Modelos previstos

| Modelo | Proveedor | Uso |
|---|---|---|
| `gemini-2.5-flash` | Google AI Studio | Por defecto |
| `llama-3.3-70b-versatile` | Groq | Comparación |
| `qwen2.5-coder:14b` | Ollama (local) | Código confidencial, sin salida a internet |
| `gpt-4o-mini` | OpenAI | Opcional |

El plan menciona Qwen2.5-Coder 7B; se usa `qwen2.5-coder:14b` porque el equipo tiene
16 GB de VRAM verificados. El modelo 7B (`qwen2.5-coder:7b`) queda como alternativa
configurable con la variable `OLLAMA_MODEL`.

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
| `LLM_TIMEOUT_SECONDS` | Tiempo máximo por llamada, en segundos |

El archivo `.env` está excluido de git. Nunca escribas claves reales en el código.

## Estructura

```text
.
├── core/
│   └── schemas.py        # Contratos de datos Pydantic v2
├── prompts/              # Prompts versionados (Fase 3)
├── samples/              # 5 scripts vulnerables de prueba
├── tests/                # Pruebas (Fase 2)
├── data/                 # Base SQLite local (Fase 3); su contenido no se versiona
├── docs/                 # Plan de desarrollo
├── .env.example
└── requirements.txt
```

## Advertencia sobre `samples/`

Los archivos de `samples/` son **vulnerables a propósito** (inyección SQL, secretos en el
código, `eval`, excepciones mal manejadas, path traversal) y sirven solo como material de
auditoría. **No los ejecutes ni reutilices su código.** Las credenciales y los datos
personales que contienen son ficticios.

## Derechos

Todos los derechos reservados. Este repositorio es público con fines académicos y no
incluye licencia de uso, copia, modificación ni distribución.
