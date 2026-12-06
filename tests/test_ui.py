"""Pruebas de la capa visual (Fase 5): formato, CSV para Excel, decisión y duplicados. Sin red."""

import csv
import io
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from core import llm_router
from core.telemetry_db import fetch_audits
from tests.fakes import RepeatTransport, finding, report_json
from ui.export import BOM, excel_csv, excel_csv_bytes
from ui.theme import color_map, esc, money, num

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.usefixtures("allow_loopback")


def test_money_shows_four_decimals_and_not_measurable() -> None:
    assert money(0.0356) == "US$0,0356"
    assert money(0.0) == "US$0,0000"
    assert money(None) == "no medible"
    assert num(12.345, 1, " %") == "12,3 %" and num(None) == "no medible"


def test_escape_neutralizes_html_from_models() -> None:
    assert esc('<img src=x onerror="a()">') == "&lt;img src=x onerror=&quot;a()&quot;&gt;"


def test_escape_pre_keeps_newlines_as_entities() -> None:
    from ui.results import esc_pre

    assert esc_pre("<script>" + chr(10) + "x") == "&lt;script&gt;&#10;x"


def test_model_colors_are_stable_and_distinct() -> None:
    names = [
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "openai/gpt-oss-120b",
        "qwen2.5-coder:14b",
    ]
    colors = color_map(names)
    assert len(set(colors.values())) == 4
    assert color_map(["gemini", "groq"]) == {"gemini": colors[names[0]], "groq": colors[names[2]]}


def test_excel_csv_format() -> None:
    rows = [{"file": "=cmd()", "cost_usd": 0.0356123, "reduced_pct": 66.666, "latency_ms": 1234.6,
             "gate_passed": True, "error": None, "reason": "a → b; c"}]  # fmt: skip
    text = excel_csv(rows)
    assert text.startswith(BOM) and excel_csv_bytes(rows).startswith(b"\xef\xbb\xbf")
    parsed = list(csv.DictReader(io.StringIO(text.lstrip(BOM)), delimiter=";"))
    assert parsed == [{
        "Archivo": "'=cmd()", "Costo estimado (USD)": "0,0356", "Reducción (%)": "66,7",
        "Latencia (ms)": "1235", "Quality Gate": "Sí", "Error": "", "reason": "a → b; c",
    }]  # fmt: skip


@pytest.fixture
def audited_app(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> AppTest:
    monkeypatch.setenv("CODEGUARD_DB_PATH", str(tmp_path / "ui.db"))
    monkeypatch.setattr("ui.common.check_ollama", lambda *_a, **_k: False)
    from ui.common import refresh_ollama

    refresh_ollama()
    monkeypatch.setenv("GEMINI_API_KEY", "DUMMY-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash")
    transport = RepeatTransport(report_json("x = 1\n", [finding(1, "x")]))
    monkeypatch.setattr(llm_router, "create_transport", lambda *_a, **_k: transport)
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()
    next(b for b in at.button if b.label == "Aplicar DLP y revisar").click().run()
    next(b for b in at.button if b.label == "Enviar código sanitizado al modelo").click().run()
    return at


def _registered(at: AppTest, decision: str) -> bool:
    return any(f"Decisión registrada: {decision}" in m.value for m in at.markdown)


def _click(at: AppTest, label: str) -> None:
    next(b for b in at.button if b.label == label).click().run()


def test_changing_a_decision_asks_for_confirmation(audited_app: AppTest, tmp_path: Path) -> None:
    at = audited_app
    _click(at, "Aceptar parche")
    assert _registered(at, "aceptado")
    _click(at, "Rechazar parche")  # pide confirmación: aún no cambia nada
    assert any("¿Cambiar la decisión" in w.value for w in at.warning)
    rows, _ = fetch_audits(tmp_path / "ui.db")
    assert rows[0]["human_decision"] == "accepted"
    _click(at, "Cancelar")
    assert not any("¿Cambiar la decisión" in w.value for w in at.warning)
    _click(at, "Rechazar parche")
    _click(at, "Sí, cambiar decisión")
    rows, _ = fetch_audits(tmp_path / "ui.db")
    assert rows[0]["human_decision"] == "rejected"
    assert _registered(at, "rechazado")


def test_stepper_marks_decision_step_after_result(audited_app: AppTest) -> None:
    html = " ".join(m.value for m in audited_app.markdown)
    assert 'class="cg-step current"' in html and "Decisión" in html
    assert "DUMMY-gemini-key" not in html


def test_duplicate_upload_of_a_sample_is_not_counted_twice() -> None:
    script = r"""
import ui.common as c
from core.batch import decode_source, list_samples

sample = list_samples()[0]
raw = sample.read_bytes().replace(b"\r\n", b"\n")
copy = decode_source("copia.py", raw.replace(b"\n", b"\r\n"))
c._uploaded_sources = lambda files: [copy]  # simula un archivo subido idéntico
c.pick_many_sources("t")
"""
    at = AppTest.from_string(script, default_timeout=30).run()
    assert not at.exception
    assert any("5 archivo(s)" in item.value for item in at.caption)
    assert any("copia.py" in item.value for item in at.info)
