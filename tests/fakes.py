"""Proveedores simulados: respuestas HTTP y transportes sin red."""

import json
from collections.abc import Callable
from typing import Any

import httpx
import httpx2

from core.llm_providers import RawResponse
from prompts.audit_prompt import AuditPrompt

ENV = {
    "GEMINI_API_KEY": "DUMMY-gemini-key",
    "GROQ_API_KEY": "DUMMY-groq-key",
    "GEMINI_MODEL": "gemini-3.5-flash",
    "GEMINI_MODEL_ALT": "gemini-3.5-flash-lite",
    "GROQ_MODEL": "openai/gpt-oss-120b",
    "OLLAMA_MODEL": "qwen2.5-coder:14b",
}
ENTRY_NAMES = ["gemini", "gemini_alt", "groq", "ollama"]


def report_json(patch: str = "x = 1\n", findings: list[dict] | None = None) -> str:
    report = {"summary": "Resumen", "findings": findings or [], "full_patched_code": patch}
    return json.dumps(report)


def finding(line: int, snippet: str, line_end: int | None = None) -> dict:
    texts = ("where_exact", "how_it_fails", "why_it_matters", "learning_note")
    return {
        "line_start": line,
        "line_end": line_end or line,
        "severity": "HIGH",
        "rule_id": "Bandit B307",
        "category": "Seguridad",
        "vulnerable_snippet": snippet,
        "suggested_fix_snippet": "fix",
        **{name: "texto" for name in texts},
    }


def response(text: str | None = None, **changes: Any) -> RawResponse:
    values = {"text": report_json() if text is None else text}
    return RawResponse(**{**values, "input_tokens": 1000, "output_tokens": 500, **changes})


class ScriptedTransport:
    """Entrega en orden respuestas o errores y guarda los prompts recibidos."""

    def __init__(self, *steps: object) -> None:
        self.steps = list(steps)
        self.prompts: list[AuditPrompt] = []

    def call(self, prompt: AuditPrompt) -> RawResponse:
        self.prompts.append(prompt)
        step = self.steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step


def provider_body(entry: str, text: str) -> dict:
    """Cuerpo HTTP de una respuesta correcta, con el formato de cada API."""
    if entry.startswith("gemini"):
        content = {"role": "model", "parts": [{"text": text}]}
        usage = {"promptTokenCount": 100, "candidatesTokenCount": 40, "thoughtsTokenCount": 7}
        return {
            "candidates": [{"content": content, "finishReason": "STOP"}],
            "usageMetadata": usage,
        }
    if entry == "groq":
        message = {"role": "assistant", "content": text}
        usage = {
            "prompt_tokens": 100,
            "completion_tokens": 47,
            "total_tokens": 147,
            "completion_tokens_details": {"reasoning_tokens": 7},
        }
        return {
            "id": "x",
            "object": "chat.completion",
            "created": 0,
            "model": "m",
            "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
            "usage": usage,
        }
    return {
        "message": {"role": "assistant", "content": text},
        "done_reason": "stop",
        "prompt_eval_count": 100,
        "eval_count": 47,
    }


Reply = Callable[[int, dict], tuple[int, dict] | BaseException]


class FakeHttp:
    """Intercepta httpx (Gemini, Ollama) y httpx2 (Groq) y registra cada solicitud."""

    def __init__(self, monkeypatch: Any, reply: Reply) -> None:
        self.reply = reply
        self.bodies: list[str] = []
        self.urls: list[str] = []
        self.timeouts: list[object] = []
        for library in (httpx, httpx2):
            monkeypatch.setattr(library.Client, "send", self._sender(library))

    def _sender(self, library: Any) -> Callable:
        def send(_client: Any, request: Any, **_kwargs: object) -> Any:
            self.urls.append(str(request.url))
            self.bodies.append(request.content.decode("utf-8"))
            self.timeouts.append(request.extensions.get("timeout"))
            outcome = self.reply(len(self.bodies), json.loads(self.bodies[-1]))
            if isinstance(outcome, BaseException):
                raise outcome
            status, body = outcome
            return library.Response(status, json=body, request=request)

        return send


class RepeatTransport:
    """Responde siempre lo mismo y cuenta las llamadas (para lotes, benchmark y la interfaz)."""

    def __init__(self, text: str | None = None) -> None:
        self.text = text
        self.calls = 0

    def call(self, _prompt: AuditPrompt) -> RawResponse:
        self.calls += 1
        return response(self.text)
