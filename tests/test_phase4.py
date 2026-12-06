"""Fase 4 (sin red): reportes, CSV, gobernanza, benchmark, lotes y reset_db."""

import csv
import importlib.util
import io
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from core.availability import check_ollama, entry_statuses, is_local_ollama
from core.batch import SourceFile, decode_source, run_many
from core.governance import compute_governance, count_secrets_once, filter_rows, manual_vs_assisted
from core.pipeline import AuditOutcome, prepare_audit, run_audit, run_prepared
from core.reports import (
    DISCLAIMER,
    ROW_COLUMNS,
    build_report,
    diff_line_counts,
    outcome_row,
    report_to_json,
    report_to_markdown,
    rows_to_csv,
    summarize_benchmark,
)
from core.telemetry_db import (
    fetch_audits,
    fetch_baselines,
    init_db,
    save_manual_baseline,
    set_human_decision,
)
from tests.fakes import ENV, RepeatTransport, finding, report_json

ROOT = Path(__file__).resolve().parent.parent
CODE = "import subprocess\nsubprocess.call('ls', shell=True)\n"
PATCH = "import subprocess\nsubprocess.call(['ls'])\n"
FAKE_AWS = "AKIAFAKEDUMMY1234567"  # no calza con el formato real; el DLP lo trata como secreto
SECRET_CODE = f"API_KEY = '{FAKE_AWS}'\n" + CODE


def make_text(line: int = 2) -> str:
    return report_json(PATCH, [finding(line, "subprocess.call('ls', shell=True)")])


def make_outcome(tmp_path: Path, code: str = CODE, entry: str = "groq") -> AuditOutcome:
    return run_audit(
        code, "demo.py", entry, env=ENV, db_path=tmp_path / "t.db",
        transport=RepeatTransport(make_text(code.count(chr(10)))),
    )  # fmt: skip


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- Pipeline separado ---


def test_prepare_does_not_call_the_model_and_run_prepared_does(tmp_path: Path) -> None:
    prepared = prepare_audit(SECRET_CODE, "dir/demo.py")
    assert prepared.file_name == "demo.py" and prepared.scrubbed.count == 1
    transport = RepeatTransport(make_text())
    assert transport.calls == 0
    outcome = run_prepared(
        prepared, "groq", env=ENV, db_path=tmp_path / "t.db", transport=transport
    )
    assert transport.calls == 1 and outcome.audit_id is not None


# --- Reportes ---


def test_report_json_has_no_original_secret_and_keeps_anchor(tmp_path: Path) -> None:
    outcome = make_outcome(tmp_path, SECRET_CODE)
    data = json.loads(report_to_json(outcome, "accepted"))
    assert FAKE_AWS not in json.dumps(data)
    assert data["human_decision"] == "accepted" and data["disclaimer"] == DISCLAIMER
    assert data["dlp"]["redacted"] == 1
    assert data["findings"][0]["anchor_verified"] is True
    assert data["static_before"]["issues"][0]["rule"].startswith(("Bandit", "Ruff"))


def test_report_markdown_sections_and_tool_labels(tmp_path: Path) -> None:
    text = report_to_markdown(make_outcome(tmp_path))
    for part in ("# Reporte CodeGuard AI: demo.py", "## Quality Gate", "Dónde:", "Lección:"):
        assert part in text
    assert "línea verificada" in text and "Bandit B602" in text and DISCLAIMER in text


def test_failed_model_report_uses_null_not_invented_values(tmp_path: Path) -> None:
    outcome = run_audit(CODE, "x.py", "groq", env={}, db_path=tmp_path / "t.db")
    data = build_report(outcome)
    assert data["patched_code"] is None and data["anchor_accuracy_pct"] is None
    assert "no medible" in report_to_markdown(outcome)


def test_diff_line_counts() -> None:
    assert diff_line_counts("--- a\n+++ b\n@@\n-x\n+y\n+z\n context\n") == (2, 1)


# --- CSV y filas ---


def test_csv_round_trip_blanks_none_and_neutralizes_formulas() -> None:
    rows = [{"file": "=cmd()", "latency_ms": None, "error": "a, b"}]
    parsed = list(csv.DictReader(io.StringIO(rows_to_csv(rows))))
    assert parsed == [{"file": "'=cmd()", "latency_ms": "", "error": "a, b"}]
    assert rows_to_csv([]).strip() == ",".join(ROW_COLUMNS)


def test_outcome_row_matches_columns(tmp_path: Path) -> None:
    row = outcome_row("groq", make_outcome(tmp_path))
    assert tuple(row) == ROW_COLUMNS
    assert row["json_valid"] is True and row["input_tokens"] == 1000


# --- Resumen de benchmark ---


def test_benchmark_summary_excludes_unmeasured_values() -> None:
    base = {"entry": "groq", "model": "m", "gate_passed": True, "json_valid": True}
    rows = [
        {**base, "latency_ms": 100.0, "input_tokens": 10, "output_tokens": 5, "cost_usd": 0.5,
         "reduced_pct": 100.0, "anchor_pct": None},
        {**base, "gate_passed": False, "json_valid": False, "latency_ms": 300.0,
         "input_tokens": None, "output_tokens": None, "cost_usd": None, "reduced_pct": None,
         "anchor_pct": 50.0},
        {**base, "entry": "ollama", "model": "q", "latency_ms": None, "input_tokens": None,
         "output_tokens": None, "cost_usd": None, "reduced_pct": None, "anchor_pct": None},
    ]  # fmt: skip
    groq, ollama = summarize_benchmark(rows)
    assert groq["runs"] == 2 and groq["avg_latency_ms"] == 200.0
    assert groq["total_cost_usd"] == 0.5 and groq["gate_pass_pct"] == 50.0
    assert groq["avg_reduced_pct"] == 100.0 and groq["avg_anchor_pct"] == 50.0
    assert groq["json_valid_pct"] == 50.0 and groq["input_tokens"] == 10
    assert ollama["avg_latency_ms"] is None and ollama["total_cost_usd"] is None


# --- Lotes y benchmark ---


def test_run_many_prepares_each_file_once_and_pauses_between_calls(tmp_path: Path) -> None:
    transport, sleeps, progress = RepeatTransport(make_text()), [], []
    files = [SourceFile("a.py", CODE), SourceFile("b.py", SECRET_CODE)]
    runs = run_many(
        files, ["groq", "gemini"], run_mode="benchmark", pause_seconds=2.0,
        db_path=tmp_path / "t.db", env=ENV, transport=transport, sleep=sleeps.append,
        on_progress=lambda *args: progress.append(args),
    )  # fmt: skip
    assert len(runs) == 4 and transport.calls == 4
    assert sleeps == [2.0, 2.0, 2.0]  # no hay pausa tras la última llamada
    assert progress[-1][:2] == (4, 4)
    rows, _ = fetch_audits(tmp_path / "t.db")
    assert {row["run_mode"] for row in rows} == {"benchmark"} and len(rows) == 4


def test_decode_source_rejects_binary_and_oversized() -> None:
    with pytest.raises(ValueError, match="UTF-8"):
        decode_source("x.py", b"\xff\xfe\x00")
    with pytest.raises(ValueError, match="supera"):
        decode_source("x.py", b"a" * 300_000)


def test_run_benchmark_script_writes_dated_csv(tmp_path: Path) -> None:
    script = load_script("run_benchmark")
    path, rows = script.run_benchmark(
        [SourceFile("a.py", CODE)], ["groq", "ollama"], pause=0, out_dir=tmp_path / "ev",
        db_path=tmp_path / "t.db", env=ENV, transport=RepeatTransport(make_text()),
        now=datetime(2026, 12, 1, 10, 30, 5),
    )  # fmt: skip
    assert path.name == "benchmark_20261201_103005.csv" and len(rows) == 2
    raw = path.read_bytes()
    assert raw.startswith(bytes([0xEF, 0xBB, 0xBF]))  # BOM: Excel respeta tildes y flechas
    text = path.read_text(encoding="utf-8-sig")
    parsed = list(csv.DictReader(text.splitlines(), delimiter=";"))
    assert len(parsed) == 2 and "Archivo" in parsed[0] and "Costo estimado (USD)" in parsed[0]


def test_run_benchmark_skips_unavailable_entries() -> None:
    script = load_script("run_benchmark")
    usable, skipped = script.usable_entries(["gemini", "groq", "ollama"], ENV, False)
    assert usable == ["gemini", "groq"] and "ollama" in skipped[0]


# --- Disponibilidad ---


def test_statuses_never_expose_key_values() -> None:
    statuses = entry_statuses({"GROQ_API_KEY": "DUMMY-secret", "GROQ_MODEL": "m"}, False)
    assert statuses["groq"].available and statuses["groq"].key_configured is True
    assert not statuses["gemini"].available and "GEMINI_API_KEY" in statuses["gemini"].detail
    assert not statuses["ollama"].available
    assert "DUMMY-secret" not in repr(statuses)


def test_ollama_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    assert is_local_ollama({}) and not is_local_ollama({"OLLAMA_BASE_URL": "http://10.0.0.5/v1"})

    def fail(*_args: object, **_kwargs: object) -> None:
        raise OSError("sin red")

    monkeypatch.setattr("core.availability.httpx.get", fail)
    assert check_ollama({}) is False


# --- Gobernanza ---


def test_governance_metrics_and_filters(tmp_path: Path) -> None:
    database = tmp_path / "t.db"
    run_audit(SECRET_CODE, "a.py", "groq", env=ENV, db_path=database,
              transport=RepeatTransport(make_text()))  # fmt: skip
    run_audit(CODE, "b.py", "gemini", env={}, db_path=database, run_mode="batch")
    rows, error = fetch_audits(database)
    assert error is None and len(rows) == 2
    data = compute_governance(rows)
    assert data["audits"] == 2 and data["secrets_intercepted"] == 1
    assert data["total_cost_usd"] is not None and data["decisions"]["pending"] == 2
    assert {item["model"] for item in data["gate_by_model"]} == {
        "openai/gpt-oss-120b",
        "(sin configurar)",
    }
    assert len(filter_rows(rows, mode="batch")) == 1
    assert filter_rows(rows, model="nada") == []
    assert compute_governance([])["total_cost_usd"] is None


def test_governance_ignores_unexpected_human_decisions() -> None:
    base = {"model_name": "m", "run_mode": "single", "secrets_redacted": 0, "gate_passed": 1,
            "estimated_cost_usd": None}  # fmt: skip
    rows = [
        {**base, "human_decision": "accepted"},
        {**base, "human_decision": None},
        {**base, "human_decision": "otra-cosa"},
        dict(base),  # sin la clave
    ]
    assert compute_governance(rows)["decisions"] == {"pending": 0, "accepted": 1, "rejected": 0}


def test_human_decision_is_saved(tmp_path: Path) -> None:
    outcome = make_outcome(tmp_path)
    assert set_human_decision(outcome.audit_id, "accepted", tmp_path / "t.db") is None
    assert fetch_audits(tmp_path / "t.db")[0][0]["human_decision"] == "accepted"
    assert set_human_decision(999, "rejected", tmp_path / "t.db") is not None


def test_manual_vs_assisted(tmp_path: Path) -> None:
    database = tmp_path / "t.db"
    make_outcome(tmp_path)
    save_manual_baseline("demo.py", 20.0, 3, "", database)
    save_manual_baseline("otro.py", 10.0, 1, "", database)
    result = manual_vs_assisted(fetch_baselines(database)[0], fetch_audits(database)[0])
    by_file = {item["file"]: item for item in result}
    assert by_file["demo.py"]["manual_minutes"] == 20.0
    gate_ok = fetch_audits(database)[0][0]["gate_passed"] == 1
    assert (by_file["demo.py"]["assisted_minutes"] is not None) == gate_ok
    assert by_file["otro.py"]["assisted_minutes"] is None


# --- reset_db ---


def test_reset_db_backs_up_and_recreates_empty(tmp_path: Path) -> None:
    script = load_script("reset_db")
    database = tmp_path / "codeguard.db"
    make_outcome(tmp_path)  # crea t.db; usamos otra base para el reset
    run_audit(CODE, "a.py", "groq", env={}, db_path=database)
    backup, error = script.reset_database(database, datetime(2026, 12, 1, 9, 8, 7))
    assert error is None and backup.name == "codeguard_20261201_090807.db.bak"
    assert len(fetch_audits(database)[0]) == 0
    with sqlite3.connect(backup) as connection:
        assert connection.execute("SELECT COUNT(*) FROM audits").fetchone()[0] == 1


def test_reset_db_main_asks_for_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    script = load_script("reset_db")
    database = tmp_path / "x.db"
    assert init_db(database) is None
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert script.main(["--db", str(database)]) == 1
    assert not list(tmp_path.glob("*.bak"))
    assert script.main(["--db", str(database), "--yes"]) == 0
    assert len(list(tmp_path.glob("*.bak"))) == 1
    assert "Respaldo" in capsys.readouterr().out


def test_reset_db_never_overwrites_existing_backup(tmp_path: Path) -> None:
    script = load_script("reset_db")
    database = tmp_path / "codeguard.db"
    when = datetime(2026, 12, 1, 9, 8, 7)
    names = set()
    for _ in range(2):
        assert init_db(database) is None
        backup, error = script.reset_database(database, when)
        assert error is None
        names.add(backup.name)
    assert names == {"codeguard_20261201_090807.db.bak", "codeguard_20261201_090807_1.db.bak"}


def test_secrets_counted_once_per_file_in_benchmark() -> None:
    def row(mode: str, name: str, secrets: int) -> dict:
        return {"run_mode": mode, "file_name": name, "secrets_redacted": secrets}

    rows = [row("benchmark", "a.py", 3)] * 4 + [row("single", "b.py", 2)]
    assert count_secrets_once(rows) == 5


def test_assisted_minutes_only_counts_passed_gate() -> None:
    baselines = [{"file_name": "a.py", "minutes_manual": 10, "issues_found_manual": 1}]
    audits = [
        {"file_name": "a.py", "gate_passed": 1, "latency_ms": 60000},
        {"file_name": "a.py", "gate_passed": 0, "latency_ms": 600000},
    ]
    item = manual_vs_assisted(baselines, audits)[0]
    assert item["assisted_minutes"] == 1.0 and item["assisted_count"] == 1
