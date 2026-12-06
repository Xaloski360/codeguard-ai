"""Aislamiento de las pruebas: sin red y sin depender del archivo .env."""

import socket
from collections.abc import Iterator
from typing import NoReturn

import pytest

from core import llm_router

CONFIG_VARIABLES = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GROQ_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_MODEL",
    "GEMINI_MODEL_ALT",
    "GROQ_MODEL",
    "OLLAMA_MODEL",
)


LOOPBACK_HOSTS = ("127.0.0.1", "::1")
OLLAMA_PORT = 11434
_real_connect = socket.socket.connect
_loopback_allowed = {"on": False}


@pytest.fixture
def allow_loopback() -> Iterator[None]:
    """AppTest crea un socketpair interno (loopback) para su bucle de eventos en Windows."""
    _loopback_allowed["on"] = True
    yield
    _loopback_allowed["on"] = False


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Falla la prueba que intente conectarse, aunque el código capture la excepción."""
    attempts: list[str] = []

    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        attempts.append("conexión")
        raise OSError("Las pruebas no pueden usar la red.")

    def guarded_connect(sock: socket.socket, address: object) -> None:
        local = isinstance(address, tuple) and address[0] in LOOPBACK_HOSTS
        if _loopback_allowed["on"] and local and address[1] != OLLAMA_PORT:
            return _real_connect(sock, address)
        refuse()

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(llm_router, "load_dotenv", lambda *_args, **_kwargs: False)
    for name in CONFIG_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    yield
    assert not attempts, "La prueba intentó conectarse a la red."
