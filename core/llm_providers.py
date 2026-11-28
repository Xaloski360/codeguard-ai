"""Transportes de cada proveedor: una llamada HTTP por invocación, sin reintentos propios.

Los reintentos y la validación del JSON viven en ``core/llm_router.py``.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
import openai
from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from core.llm_errors import ProviderError, http_error, transport_error
from core.schemas import AuditReport
from prompts.audit_prompt import AuditPrompt

TEMPERATURE = 0.1
GROQ_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_OLLAMA_URL = "http://localhost:11434/v1"
DEFAULT_NUM_CTX = 16384
DEFAULT_TIMEOUT_SECONDS = 120.0
_CONTEXT_WARNING_RATIO = 0.8


@dataclass(frozen=True)
class RawResponse:
    """Respuesta cruda y medida de una llamada facturable."""

    text: str
    input_tokens: int
    output_tokens: int  # incluye los tokens de razonamiento
    reasoning_tokens: int | None = None
    truncated: bool = False
    warnings: tuple[str, ...] = ()


class Transport(Protocol):
    def call(self, prompt: AuditPrompt) -> RawResponse: ...


def _retry_seconds(value: object) -> float | None:
    try:
        return float(str(value).removesuffix("s"))
    except ValueError:
        return None


class GeminiTransport:
    """SDK nativo google-genai (las claves "AQ." no sirven en el endpoint tipo OpenAI)."""

    def __init__(
        self, model: str, model_var: str, api_key: str, timeout: float, level: str
    ) -> None:
        self.model, self.model_var, self.timeout = model, model_var, timeout
        # Sin GEMINI_THINKING_LEVEL se usa el mínimo del SDK y se sube si el modelo lo rechaza.
        self.adaptive = not level
        self.level = self._parse_level(level or types.ThinkingLevel.MINIMAL.value)
        self.client = genai.Client(
            api_key=api_key,
            vertexai=False,
            http_options=types.HttpOptions(
                timeout=int(timeout * 1000),  # el SDK usa milisegundos
                retry_options=types.HttpRetryOptions(attempts=1),  # 1 intento = sin reintentos
            ),
        )

    @staticmethod
    def _parse_level(level: str) -> types.ThinkingLevel:
        valid = [item.value for item in types.ThinkingLevel if "UNSPECIFIED" not in item.value]
        if level.upper() not in valid:
            raise ProviderError(f"GEMINI_THINKING_LEVEL no válido; usa uno de: {', '.join(valid)}")
        return types.ThinkingLevel(level.upper())

    def _config(self, prompt: AuditPrompt) -> types.GenerateContentConfig:
        return types.GenerateContentConfig(
            system_instruction=prompt.system,
            temperature=TEMPERATURE,
            response_mime_type="application/json",
            response_schema=AuditReport,
            thinking_config=types.ThinkingConfig(thinking_level=self.level),
        )

    def _api_error(self, error: genai_errors.APIError) -> ProviderError:
        detail = f"{error.details} {error.message}"  # solo para clasificar, nunca se muestra
        if error.code == 401 and "ACCESS_TOKEN_TYPE_UNSUPPORTED" in detail:
            return ProviderError(
                'Autenticación rechazada (401 ACCESS_TOKEN_TYPE_UNSUPPORTED): las claves "AQ." '
                "solo funcionan con la API nativa de Gemini; revisa GEMINI_API_KEY y el SDK "
                "google-genai"
            )
        if error.code == 400 and "API_KEY_INVALID" in detail:
            return http_error(401, self.model_var, "GEMINI_API_KEY")
        if error.code == 400 and "thinking" in detail.lower():
            if self.adaptive and self.level == types.ThinkingLevel.MINIMAL:
                self.level = types.ThinkingLevel.LOW
                return ProviderError("El modelo no admite thinking_level MINIMAL", "adjust")
            return ProviderError(
                f"El modelo rechazó el nivel de razonamiento; revisa GEMINI_THINKING_LEVEL "
                f"o {self.model_var}"
            )
        delay = re.search(r"retryDelay\W+([\d.]+)s", detail)
        retry_after = _retry_seconds(delay.group(1)) if delay else None
        return http_error(error.code, self.model_var, "GEMINI_API_KEY", retry_after)

    def call(self, prompt: AuditPrompt) -> RawResponse:
        try:
            response = self.client.models.generate_content(
                model=self.model, contents=prompt.user, config=self._config(prompt)
            )
            return self._parse(response)
        except genai_errors.APIError as error:
            raise self._api_error(error) from None
        except Exception as error:  # red, timeout o respuesta inesperada del SDK
            raise transport_error(error, self.timeout) from None

    @staticmethod
    def _parse(response: Any) -> RawResponse:
        usage = response.usage_metadata
        thoughts = getattr(usage, "thoughts_token_count", None) or 0
        candidates = getattr(usage, "candidates_token_count", None) or 0
        reason = response.candidates[0].finish_reason if response.candidates else None
        return RawResponse(
            text=response.text or "",
            input_tokens=getattr(usage, "prompt_token_count", None) or 0,
            output_tokens=candidates + thoughts,
            reasoning_tokens=thoughts,
            truncated="MAX_TOKENS" in str(reason),
        )


class GroqTransport:
    """API de Groq mediante el cliente compatible con OpenAI."""

    def __init__(self, model: str, api_key: str, timeout: float, effort: str) -> None:
        self.model, self.timeout, self.effort = model, timeout, effort
        self.use_schema = True
        self.client = openai.OpenAI(
            api_key=api_key, base_url=GROQ_BASE_URL, max_retries=0, timeout=timeout
        )

    def _request(self, prompt: AuditPrompt) -> dict[str, Any]:
        response_format: dict[str, Any] = {"type": "json_object"}
        if self.use_schema:
            schema = AuditReport.model_json_schema()
            response_format = {
                "type": "json_schema",
                "json_schema": {"name": "audit_report", "schema": schema},
            }
        request: dict[str, Any] = {
            "model": self.model,
            "temperature": TEMPERATURE,
            "response_format": response_format,
            "messages": [
                {"role": "system", "content": prompt.system},
                {"role": "user", "content": prompt.user},
            ],
        }
        if self.effort:
            request["reasoning_effort"] = self.effort
        return request

    def _status_error(self, error: openai.APIStatusError) -> ProviderError:
        detail = f"{error.body}".lower()  # solo para clasificar, nunca se muestra
        if error.status_code == 400:
            if "json_validate_failed" in detail:
                return ProviderError(
                    "Groq descartó la salida del modelo por no cumplir el JSON", "invalid_json"
                )
            if self.effort and "reasoning_effort" in detail:
                self.effort = ""
                return ProviderError("El modelo no admite reasoning_effort", "adjust")
            if self.use_schema and ("json_schema" in detail or "response_format" in detail):
                self.use_schema = False
                return ProviderError("El modelo no admite JSON Schema", "adjust")
        retry_after = _retry_seconds(error.response.headers.get("retry-after"))
        return http_error(error.status_code, "GROQ_MODEL", "GROQ_API_KEY", retry_after)

    def call(self, prompt: AuditPrompt) -> RawResponse:
        try:
            response = self.client.chat.completions.create(**self._request(prompt))
            return self._parse(response)
        except openai.APIStatusError as error:
            raise self._status_error(error) from None
        except Exception as error:  # red, timeout o respuesta inesperada del SDK
            raise transport_error(error, self.timeout) from None

    @staticmethod
    def _parse(response: Any) -> RawResponse:
        usage, choice = response.usage, response.choices[0]
        prompt_tokens = usage.prompt_tokens or 0
        completion = usage.completion_tokens or 0
        # completion_tokens ya incluye el razonamiento; si un día no fuera así, el total
        # lo delata. Con el máximo nunca se suma dos veces.
        output = max(completion, (usage.total_tokens or 0) - prompt_tokens)
        details = getattr(usage, "completion_tokens_details", None)
        return RawResponse(
            text=choice.message.content or "",
            input_tokens=prompt_tokens,
            output_tokens=output,
            reasoning_tokens=getattr(details, "reasoning_tokens", None),
            truncated=choice.finish_reason == "length",
        )


class OllamaTransport:
    """API nativa /api/chat de Ollama (permite fijar num_ctx y el JSON Schema)."""

    def __init__(self, model: str, base_url: str, num_ctx: int, timeout: float) -> None:
        host = base_url.rstrip("/").removesuffix("/v1")
        self.url = f"{host}/api/chat"
        self.model, self.num_ctx, self.timeout = model, num_ctx, timeout

    def _check_context(self, prompt: AuditPrompt) -> list[str]:
        characters = len(prompt.system) + len(prompt.user)
        # Si no cabe, Ollama recorta el prompt en silencio y auditaría código incompleto.
        if characters // 4 > self.num_ctx:
            raise ProviderError(
                f"El archivo no cabe en la ventana de contexto (OLLAMA_NUM_CTX={self.num_ctx}); "
                "auméntala o usa un archivo más pequeño"
            )
        if characters // 3 > self.num_ctx * _CONTEXT_WARNING_RATIO:
            return [f"El prompt se acerca a OLLAMA_NUM_CTX={self.num_ctx}; puede recortarse"]
        return []

    def _payload(self, prompt: AuditPrompt) -> dict[str, Any]:
        return {
            "model": self.model,
            "stream": False,
            "format": AuditReport.model_json_schema(),
            "options": {"num_ctx": self.num_ctx, "temperature": TEMPERATURE},
            "messages": [
                {"role": "system", "content": prompt.system},
                {"role": "user", "content": prompt.user},
            ],
        }

    def call(self, prompt: AuditPrompt) -> RawResponse:
        warnings = self._check_context(prompt)
        try:
            response = httpx.post(
                self.url, json=self._payload(prompt), timeout=self.timeout, trust_env=False
            )
            if response.status_code != 200:
                raise self._status_error(response.status_code)
            return self._parse(response.json(), warnings)
        except ProviderError:
            raise
        except httpx.ConnectError:
            raise ProviderError(
                "Ollama no está disponible; inicia el servicio y revisa OLLAMA_BASE_URL"
            ) from None
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
            raise ProviderError("Ollama devolvió una respuesta con formato inesperado") from None
        except Exception as error:  # timeout, URL inválida u otro fallo de red
            raise transport_error(error, self.timeout) from None

    @staticmethod
    def _status_error(status: int) -> ProviderError:
        if status == 404:
            return ProviderError(
                "Modelo no disponible en Ollama (¿no está descargado?); revisa OLLAMA_MODEL "
                "o ejecuta 'ollama pull'"
            )
        return http_error(status, "OLLAMA_MODEL", "OLLAMA_BASE_URL")

    def _parse(self, data: dict[str, Any], warnings: list[str]) -> RawResponse:
        input_tokens = data.get("prompt_eval_count") or 0
        output_tokens = data.get("eval_count") or 0
        if input_tokens + output_tokens >= self.num_ctx * _CONTEXT_WARNING_RATIO:
            warnings.append(
                f"La respuesta usó {input_tokens + output_tokens} de {self.num_ctx} tokens "
                "de contexto (OLLAMA_NUM_CTX)"
            )
        return RawResponse(
            text=data["message"]["content"] or "",
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            truncated=data.get("done_reason") == "length",
            warnings=tuple(warnings),
        )


def _setting(env: Mapping[str, str], name: str, default: str = "") -> str:
    return env.get(name, "").strip() or default


def _positive_number(env: Mapping[str, str], name: str, default: float) -> float:
    try:
        value = float(_setting(env, name, str(default)))
    except ValueError:
        value = 0.0
    if not 0 < value < float("inf"):
        raise ProviderError(f"{name} debe ser un número positivo")
    return value


def read_timeout(env: Mapping[str, str]) -> float:
    """Tiempo máximo por llamada (LLM_TIMEOUT_SECONDS)."""
    return _positive_number(env, "LLM_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)


def create_transport(
    provider: str, model: str, model_var: str, env: Mapping[str, str]
) -> Transport:
    """Construye el transporte desde la configuración; lanza ProviderError si está incompleta."""
    timeout = read_timeout(env)
    if provider == "ollama":
        num_ctx = int(_positive_number(env, "OLLAMA_NUM_CTX", DEFAULT_NUM_CTX))
        base_url = _setting(env, "OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL)
        return OllamaTransport(model, base_url, num_ctx, timeout)
    key_var = f"{provider.upper()}_API_KEY"
    api_key = _setting(env, key_var)
    if not api_key:
        raise ProviderError(f"Falta {key_var}; configúrala en el archivo .env")
    if provider == "gemini":
        level = _setting(env, "GEMINI_THINKING_LEVEL")
        return GeminiTransport(model, model_var, api_key, timeout, level)
    effort = _setting(env, "GROQ_REASONING_EFFORT", "low")
    return GroqTransport(model, api_key, timeout, effort)
