"""Router unificado: 4 entradas, un mismo ``LLMResult`` y nunca una excepción hacia afuera.

Flujo: verifica que el código pasó por el DLP, arma el prompt, llama al proveedor,
limpia y valida el JSON (1 reintento), espera ante HTTP 429 y calcula el costo.
Pasado el tope total (2 x LLM_TIMEOUT_SECONDS) no se inician más esperas ni reintentos.
"""

import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv
from pydantic import ValidationError

from core.dlp_scrubber import ScrubResult, scrub_code
from core.llm_errors import ProviderError
from core.llm_providers import RawResponse, Transport, create_transport, read_timeout
from core.schemas import AuditReport, LLMResult, Provider, StaticIssue
from prompts.audit_prompt import AuditPrompt, build_audit_prompt, with_retry_feedback

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
UNCONFIGURED_MODEL = "(sin configurar)"

# USD por 1 millón de tokens (entrada, salida). Única tabla de tarifas del proyecto.
PRICING: dict = {
    "verified_at": "2026-11-28",
    "usd_per_million": {
        "gemini-3.5-flash-lite": (0.30, 2.50),
        "gemini-3.5-flash": (1.50, 9.00),
        "openai/gpt-oss-120b": (0.15, 0.60),
        "ollama": (0.0, 0.0),  # cualquier modelo local (sin contar la electricidad)
        "gpt-4o-mini": (0.15, 0.60),
    },
}

# entrada del router -> (proveedor, variable de .env con el nombre del modelo)
ENTRIES: dict[str, tuple[Provider, str]] = {
    "gemini": ("gemini", "GEMINI_MODEL"),
    "gemini_alt": ("gemini", "GEMINI_MODEL_ALT"),
    "groq": ("groq", "GROQ_MODEL"),
    "ollama": ("ollama", "OLLAMA_MODEL"),
}

# Etiqueta que ve el usuario (decisión del 28-nov: flash aprobó el gate en samples/04 y
# flash-lite no, por eso flash es el defecto "calidad").
ENTRY_LABELS: dict[str, str] = {
    "gemini": "Gemini (calidad, por defecto)",
    "gemini_alt": "Gemini (económico)",
    "groq": "Groq (GPT-OSS 120B)",
    "ollama": "Ollama (local)",
}

MAX_JSON_RETRIES = 1
RATE_LIMIT_WAITS = (5.0, 15.0)  # segundos; acotado para no colgar una demo
MAX_RETRY_AFTER = 30.0
_MAX_ADJUSTMENTS = 3
TOTAL_TIMEOUT_FACTOR = 2
TIME_LIMIT_MESSAGE = "Se alcanzó el tiempo máximo de la auditoría; no se reintenta"
_MAX_ERRORS_SHOWN = 3


@dataclass
class _Tally:
    """Acumulado de todos los intentos de una auditoría."""

    input_tokens: int = 0
    output_tokens: int = 0
    elapsed_ms: float = 0.0  # todas las llamadas, también las fallidas; sin esperas
    retries: int = 0
    json_retries: int = 0
    rate_retries: int = 0
    adjustments: int = 0
    json_cleaned: bool = False

    def add(self, response: RawResponse) -> None:
        self.input_tokens += response.input_tokens
        self.output_tokens += response.output_tokens


def estimate_cost(provider: str, model: str, input_tokens: int, output_tokens: int) -> float | None:
    """Costo en USD; None si no hay tarifa registrada para el modelo."""
    price = PRICING["usd_per_million"].get("ollama" if provider == "ollama" else model)
    if price is None:
        return None
    return (input_tokens * price[0] + output_tokens * price[1]) / 1_000_000


def clean_json(text: str) -> tuple[str, bool]:
    """Quita bloques ```json y texto fuera de las llaves; indica si hubo limpieza."""
    stripped = text.strip()
    start, end = stripped.find("{"), stripped.rfind("}")
    if start < 0 or end < start:
        return stripped, False
    cleaned = stripped[start : end + 1]
    return cleaned, cleaned != stripped


def _validation_summary(error: ValidationError) -> str:
    # Solo ubicación y tipo: el contenido que devolvió el modelo no se registra.
    errors = error.errors(include_input=False, include_url=False)
    return "; ".join(map(_describe_error, errors[:_MAX_ERRORS_SHOWN]))


def _describe_error(item: Mapping) -> str:
    text = f"{'.'.join(map(str, item['loc'])) or 'respuesta'}: {item['type']}"
    # Los "value_error" vienen de nuestros validadores: su mensaje dice qué corregir.
    if item["type"] == "value_error":
        text += f" ({item['msg'].removeprefix('Value error, ').rstrip('.')})"
    return text


def _result(
    provider: Provider,
    model: str,
    tally: _Tally,
    report: AuditReport | None = None,
    error: str | None = None,
) -> LLMResult:
    billed = tally.input_tokens + tally.output_tokens > 0
    cost = None
    if billed:
        cost = estimate_cost(provider, model, tally.input_tokens, tally.output_tokens)
    return LLMResult(
        model_name=model,
        provider=provider,
        latency_ms=tally.elapsed_ms,
        input_tokens=tally.input_tokens,
        output_tokens=tally.output_tokens,
        estimated_cost_usd=cost,
        raw_json_valid=report is not None,
        parsed_report=report,
        error=error,
        retries=tally.retries,
        json_cleaned=tally.json_cleaned,
    )


def _parse_report(response: RawResponse, tally: _Tally) -> tuple[AuditReport | None, str]:
    text, cleaned = clean_json(response.text)
    tally.json_cleaned = tally.json_cleaned or cleaned  # basta con que un intento la necesite
    try:
        return AuditReport.model_validate_json(text), ""
    except ValidationError as error:
        if response.truncated:
            return None, "Respuesta truncada por el límite de tokens del modelo"
        detail = _validation_summary(error) if text else "respuesta vacía"
        return None, f"El modelo no entregó un JSON válido ({detail})"


def _retry_wait(error: ProviderError, tally: _Tally) -> float | None:
    """Segundos a esperar antes de reintentar; None si la política no permite otro intento."""
    if error.kind == "adjust" and tally.adjustments < _MAX_ADJUSTMENTS:
        tally.adjustments += 1
        return 0.0
    if error.kind == "invalid_json" and tally.json_retries < MAX_JSON_RETRIES:
        tally.json_retries += 1
        return 0.0
    if error.kind != "rate_limit" or tally.rate_retries >= len(RATE_LIMIT_WAITS):
        return None
    if (error.retry_after or 0) > MAX_RETRY_AFTER:
        return None  # probablemente una cuota diaria: no tiene sentido esperar
    tally.rate_retries += 1
    return error.retry_after or RATE_LIMIT_WAITS[tally.rate_retries - 1]


def _out_of_time(deadline: float, wait: float = 0.0) -> bool:
    return time.monotonic() + wait >= deadline


def _call_loop(
    transport: Transport,
    prompt: AuditPrompt,
    tally: _Tally,
    warnings: list[str],
    sleep: Callable[[float], None],
    deadline: float,
) -> tuple[AuditReport | None, str | None]:
    request = prompt
    while True:
        started = time.perf_counter()
        try:
            response = transport.call(request)
        except ProviderError as error:
            tally.elapsed_ms += (time.perf_counter() - started) * 1000
            wait = _retry_wait(error, tally)
            if wait is None:
                return None, error.message
            if _out_of_time(deadline, wait):
                return None, f"{error.message}. {TIME_LIMIT_MESSAGE}"
            if wait:
                sleep(wait)
        else:
            tally.elapsed_ms += (time.perf_counter() - started) * 1000
            tally.add(response)
            warnings.extend(response.warnings)
            report, problem = _parse_report(response, tally)
            if report is not None:
                return report, None
            # Repetir una respuesta truncada solo volvería a gastar tokens.
            if response.truncated or tally.json_retries >= MAX_JSON_RETRIES:
                return None, problem
            if _out_of_time(deadline):
                return None, f"{problem}. {TIME_LIMIT_MESSAGE}"
            tally.json_retries += 1
            request = with_retry_feedback(prompt, problem)
        tally.retries += 1


def _load_environment() -> Mapping[str, str]:
    load_dotenv(ENV_PATH, override=False)  # las variables del proceso tienen prioridad
    return os.environ


def load_environment() -> Mapping[str, str]:
    """Variables del proceso más `.env` (la usa también la interfaz para mostrar el estado)."""
    return _load_environment()


def _passed_dlp(scrubbed: object) -> bool:
    # Segunda barrera: un ScrubResult armado a mano con secretos tampoco sale.
    return isinstance(scrubbed, ScrubResult) and scrub_code(scrubbed.sanitized_code).count == 0


def run_llm(
    entry: str,
    scrubbed: ScrubResult,
    issues: Sequence[StaticIssue] = (),
    *,
    env: Mapping[str, str] | None = None,
    warnings: list[str] | None = None,
    transport: Transport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LLMResult:
    """Audita con el modelo de la entrada indicada. Solo acepta la salida del DLP.

    ``warnings`` (opcional) recibe avisos no fatales, p. ej. contexto de Ollama casi lleno.
    ``env``, ``transport`` y ``sleep`` permiten simular el proveedor en las pruebas.
    """
    tally = _Tally()
    known = entry in ENTRIES
    provider, model_var = ENTRIES.get(entry, ("openai", ""))
    model = UNCONFIGURED_MODEL
    try:
        if not known:
            return _result(provider, model, tally, error="Entrada de modelo desconocida")
        env = _load_environment() if env is None else env
        model = env.get(model_var, "").strip() or UNCONFIGURED_MODEL
        if model == UNCONFIGURED_MODEL:
            message = f"Modelo sin configurar; define {model_var} en el archivo .env"
            return _result(provider, model, tally, error=message)
        if not _passed_dlp(scrubbed):
            message = "Envío bloqueado: el código no pasó correctamente por el DLP"
            return _result(provider, model, tally, error=message)
        prompt = build_audit_prompt(scrubbed, issues)
        deadline = time.monotonic() + TOTAL_TIMEOUT_FACTOR * read_timeout(env)
        transport = transport or create_transport(provider, model, model_var, env)
        notes = warnings if warnings is not None else []
        report, error = _call_loop(transport, prompt, tally, notes, sleep, deadline)
        return _result(provider, model, tally, report, error)
    except ProviderError as error:
        return _result(provider, model, tally, error=error.message)
    except Exception as error:  # última barrera: la demo no se cae
        message = f"Error inesperado en el router ({type(error).__name__})"
        return _result(provider, model, tally, error=message)
