"""Prueba de humo de la interfaz con AppTest: sin red, con modelo simulado y base temporal."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core import llm_router
from core.telemetry_db import fetch_audits
from tests.fakes import RepeatTransport, finding, report_json

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.usefixtures("allow_loopback")


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Base temporal y Ollama apagado (el chequeo real abriría un socket)."""
    database = tmp_path / "ui.db"
    monkeypatch.setenv("CODEGUARD_DB_PATH", str(database))
    monkeypatch.setattr("ui.common.check_ollama", lambda *_args, **_kwargs: False)
    from ui.common import refresh_ollama

    refresh_ollama()
    return database


def new_app() -> AppTest:
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)


def button(at: AppTest, label: str):
    return next(item for item in at.button if item.label == label)


def has_button(at: AppTest, label: str) -> bool:
    return any(item.label == label for item in at.button)


def test_app_loads_with_all_keys_missing(app_env: Path) -> None:
    at = new_app().run()
    assert not at.exception
    assert len(at.tabs) == 4
    sidebar = " ".join(item.value for item in at.sidebar.markdown)
    assert "Falta GEMINI_API_KEY" in sidebar and "Falta OLLAMA_MODEL" in sidebar
    assert "Sin clave" in sidebar
    assert any("mide errores, no comportamiento" in item.value for item in at.markdown)


def test_dlp_confirm_result_and_rerun_does_not_call_model_again(
    app_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "DUMMY-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash")
    transport = RepeatTransport(report_json("x = 1\n", [finding(1, "x")]))
    monkeypatch.setattr(llm_router, "create_transport", lambda *_args, **_kwargs: transport)

    at = new_app().run()
    assert not at.exception and not has_button(at, "Enviar código sanitizado al modelo")
    button(at, "Aplicar DLP y revisar").click().run()
    assert not at.exception and transport.calls == 0  # el DLP no envía nada
    assert any("datos sensibles redactados" in item.value for item in at.markdown)

    button(at, "Enviar código sanitizado al modelo").click().run()
    assert not at.exception and transport.calls == 1
    assert any(
        "cg-verdict" in item.value
        and ("Quality Gate aprobado" in item.value or "Quality Gate rechazado" in item.value)
        for item in at.markdown
    )

    at.run()  # un rerun cualquiera
    at.run()
    assert transport.calls == 1

    button(at, "Aceptar parche").click().run()
    assert not at.exception and transport.calls == 1
    rows, error = fetch_audits(app_env)
    assert error is None and len(rows) == 1 and rows[0]["human_decision"] == "accepted"
    assert rows[0]["run_mode"] == "single"


def test_unavailable_model_disables_confirmation(app_env: Path) -> None:
    at = new_app().run()
    button(at, "Aplicar DLP y revisar").click().run()
    assert not at.exception
    assert (
        not has_button(at, "Enviar código sanitizado al modelo")
        or button(at, "Enviar código sanitizado al modelo").disabled
    )
    assert any("no está disponible" in item.value for item in at.warning)


def test_batch_tab_runs_all_samples_once_and_rerun_is_free(
    app_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "DUMMY-groq-key")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    transport = RepeatTransport(report_json("x = 1\n"))
    monkeypatch.setattr(llm_router, "create_transport", lambda *_args, **_kwargs: transport)

    at = new_app().run()
    next(item for item in at.selectbox if item.key == "batch_entry").select("groq")
    next(item for item in at.number_input if item.key == "batch_pause").set_value(0.0)
    next(item for item in at.checkbox if item.label.startswith("Confirmo el envío de los")).check()
    at.run()
    button(at, "Auditar lote").click().run()
    assert not at.exception and transport.calls == 5
    at.run()
    assert transport.calls == 5
    rows, _ = fetch_audits(app_env)
    assert len(rows) == 5 and {row["run_mode"] for row in rows} == {"batch"}
