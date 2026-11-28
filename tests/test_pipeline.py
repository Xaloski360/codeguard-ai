"""Conservación, marcadores, anclaje, telemetría y pipeline completo (sin red)."""

import importlib.util
import sqlite3
import time
from dataclasses import replace
from pathlib import Path

import pytest

from core import pipeline
from core.anchoring import anchor_accuracy_pct, anchor_findings
from core.conservation import find_lost_functionality
from core.dlp_scrubber import SecretType, scrub_code
from core.llm_errors import ProviderError
from core.pipeline import run_audit
from core.schemas import AuditReport, QualityGateResult, StaticIssue, StaticMetrics
from core.telemetry_db import (
    AUDIT_COLUMNS,
    AuditRecord,
    save_audit,
    save_manual_baseline,
    summarize,
)
from core.verifier import REASON_LOST_PREFIX, REASON_MARKERS, evaluate_quality_gate
from prompts.audit_prompt import OMITTED_MESSAGE
from tests.fakes import (
    ENTRY_NAMES,
    ENV,
    FakeHttp,
    ScriptedTransport,
    finding,
    provider_body,
    report_json,
    response,
)
from tests.test_core import FIXED_CODE, SAMPLE_02_SECRETS, SAMPLES, make_metrics, read_sample

ROOT = Path(__file__).resolve().parent.parent
ORIGINAL = """\
class Store:
    def get(self, key, /, default=None, *args, strict=False, **extra):
        def inner(value):
            return value
        return inner(key)

    async def save(self, item):
        await item.flush()


def total(values):
    result = 0
    for value in values:
        result += value
    return result
"""


# --- Conservación ---


def test_conservation_accepts_changed_defaults_and_new_helpers() -> None:
    patched = ORIGINAL.replace("default=None", "default=0").replace("strict=False", "strict=True")
    patched += "\n\ndef helper():\n    return 1\n"
    assert find_lost_functionality(ORIGINAL, patched) is None


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("def total(values)", "def suma(values)", "falta la función 'total'"),
        ("def inner(value)", "def other(value)", "falta la función 'Store.get.inner'"),
        ("async def save", "def save", "pasa de función async a función"),
        ("class Store:", "class Shop:", "falta la clase 'Store'"),
        ("def total(values)", "def total(items)", "'total' cambia sus parámetros"),
        ("key, /,", "key,", "'Store.get' cambia sus parámetros"),
        ("*args, strict=False", "strict=False", "'Store.get' cambia sus parámetros"),
        ("strict=False, ", "", "'Store.get' cambia sus parámetros"),
        (", **extra", "", "'Store.get' cambia sus parámetros"),
        ("save(self, item)", "save(self, item, force=False)", "cambia sus parámetros"),
    ],
)
def test_conservation_detects_signature_changes(old: str, new: str, expected: str) -> None:
    patched = ORIGINAL.replace(old, new).replace("await item.flush()", "item.flush()")
    assert expected in find_lost_functionality(ORIGINAL, patched)


def test_conservation_requires_half_of_the_statements() -> None:
    original = "def f():\n" + "".join(f"    x{n} = {n}\n" for n in range(9))
    assert find_lost_functionality(original, "def f():\n" + "    pass\n" * 4) is None
    detail = find_lost_functionality(original, "def f():\n    pass\n")
    assert "2 de 10 sentencias" in detail


def test_conservation_detects_lost_duplicate_definition() -> None:
    twice = "def f():\n    return 1\n\n\ndef f():\n    return 2\n"
    assert "repetida" in find_lost_functionality(twice, "def f():\n    return 1\n    return 2\n")


def test_gate_rejects_patch_that_deletes_functionality() -> None:
    original = "def run(text):\n    return eval(text)\n"
    result = evaluate_quality_gate(original, "x = 1\n")
    assert not result.gate_passed
    assert result.gate_reason.startswith(f"{REASON_LOST_PREFIX}: falta la función 'run'")
    assert result.issues_after == 0 and result.issues_reduced_pct == 100


@pytest.mark.parametrize(
    "marker",
    [
        "[REDACTED_API_KEY_1]",
        "[redacted]",
        "[Redacted_Email_2]",
        "<REDACTED>",
        "<redacted_token>",
        "REDACTED_PASSWORD",
        "redacted_value",
    ],
)
def test_gate_rejects_every_marker_variant(marker: str) -> None:
    patch = f'{FIXED_CODE}KEY = "{marker}"\n'
    result = evaluate_quality_gate(FIXED_CODE, patch, make_metrics(ruff=1), make_metrics())
    assert result.gate_reason == REASON_MARKERS and not result.gate_passed


def test_gate_before_not_measurable_is_none() -> None:
    before = make_metrics(errors=("Bandit: fallo",))
    for patch in (None, FIXED_CODE):
        result = evaluate_quality_gate(FIXED_CODE, patch, before, make_metrics())
        assert (result.issues_before, result.security_issues_before) == (None, None)
    with pytest.raises(ValueError):
        QualityGateResult(
            gate_passed=True,
            gate_reason="ok",
            issues_after=0,
            security_issues_after=0,
            issues_reduced_pct=0,
            syntax_valid_after=True,
        )


# --- Anclaje ---


def test_anchor_ignores_spaces_but_requires_the_cited_lines() -> None:
    code = "import os\n\ndef run(text):\n    return eval( text )\n"
    findings = [
        finding(4, "return eval(text)"),
        finding(3, "def run(text):\nreturn eval(text)", line_end=4),
        finding(1, "return eval(text)"),
        finding(4, "4 | return eval(text)"),
        finding(40, "return eval(text)"),
    ]
    report = AuditReport.model_validate_json(report_json(findings=findings))
    anchored = anchor_findings(report, code)
    assert [item.anchor_verified for item in anchored] == [True, True, False, False, False]
    assert anchor_accuracy_pct(anchored) == 40
    assert anchor_accuracy_pct([]) is None
    assert anchor_findings(None, code) == []
    assert "anchor_verified" not in str(AuditReport.model_json_schema())


# --- Ningún secreto sale ---


@pytest.mark.parametrize("entry", ENTRY_NAMES)
def test_no_secret_reaches_any_provider(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, entry: str
) -> None:
    text = report_json()
    http = FakeHttp(monkeypatch, lambda _call, _body: (200, provider_body(entry, text)))
    database = tmp_path / "audit.db"
    outcome = run_audit(
        read_sample("02_hardcoded_secrets_etl.py"),
        str(SAMPLES / "02_hardcoded_secrets_etl.py"),
        entry,
        env=ENV,
        db_path=database,
    )
    assert outcome.llm.raw_json_valid and len(http.bodies) == 1
    payload = http.bodies[0] + http.urls[0]
    visible = repr(outcome)
    stored = database.read_bytes().decode("utf-8", errors="ignore")
    assert "B105" in payload and "[REDACTED_PASSWORD_1]" in payload
    for _, _, secret in SAMPLE_02_SECRETS:
        assert secret not in payload
        assert secret not in visible
        assert secret not in stored
    assert outcome.file_name == "02_hardcoded_secrets_etl.py"


def test_safe_metrics_keep_counts_and_hide_unknown_messages() -> None:
    scrubbed = scrub_code('password = "DUMMY-pass-01"\n')
    issue = StaticIssue(tool="bandit", rule_id="B105", line=1, message="'DUMMY-pass-01'")
    # El detalle de stderr se omite aunque no cite el valor completo.
    errors = ["Ruff: DUMMY-pass-01", "Bandit: falló cerca de DUMMY-pa"]
    original = StaticMetrics(syntax_valid=True, issues=[issue], tool_errors=errors)
    assert scrubbed.count == 1
    safe = pipeline.make_safe_metrics(original, StaticMetrics(syntax_valid=True))
    assert safe.tool_errors == [f"Ruff: {OMITTED_MESSAGE}", f"Bandit: {OMITTED_MESSAGE}"]
    assert safe.total_issues == 1
    assert safe.issues[0].message == OMITTED_MESSAGE
    assert "DUMMY-pass-01" not in repr(safe)


# --- Pipeline y telemetría ---


def rows(database: Path) -> list[sqlite3.Row]:
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute("SELECT * FROM audits").fetchall()
    finally:
        connection.close()


def test_pipeline_end_to_end_records_the_audit(tmp_path: Path) -> None:
    code = "def run(text):\n    return eval(text)\n"
    patch = "import ast\n\n\ndef run(text):\n    return ast.literal_eval(text)\n"
    answer = report_json(patch, [finding(2, "return eval(text)")])
    database = tmp_path / "audit.db"
    outcome = run_audit(
        code,
        "demo.py",
        "groq",
        env=ENV,
        db_path=database,
        run_mode="benchmark",
        transport=ScriptedTransport(response(answer)),
    )
    assert outcome.gate.gate_passed, outcome.gate.gate_reason
    assert outcome.anchor_accuracy_pct == 100 and outcome.audit_id == 1
    row = rows(database)[0]
    assert set(row.keys()) == AUDIT_COLUMNS
    assert (row["gate_passed"], row["run_mode"], row["human_decision"]) == (
        1,
        "benchmark",
        "pending",
    )
    assert (row["issues_before"], row["issues_after"], row["prompt_version"]) == (1, 0, "v1.0")
    assert "literal_eval" not in str(dict(row))


def test_pipeline_failure_is_recorded_with_nulls(tmp_path: Path) -> None:
    database = tmp_path / "audit.db"
    outcome = run_audit("def broken(:\n", "x.py", "gemini", env={}, db_path=database)
    row = rows(database)[0]
    assert not outcome.gate.gate_passed and "GEMINI_MODEL" in row["error"]
    for column in (
        "latency_ms",
        "input_tokens",
        "output_tokens",
        "estimated_cost_usd",
        "anchor_accuracy_pct",
        "syntax_valid_after",
        "issues_before",
        "issues_after",
        "security_before",
        "security_after",
        "issues_reduced_pct",
    ):
        assert row[column] is None, column


def test_database_failure_does_not_break_the_audit(tmp_path: Path) -> None:
    blocker = tmp_path / "archivo"
    blocker.write_text("x", encoding="utf-8")
    outcome = run_audit(
        "x = 1\n",
        "x.py",
        "gemini",
        env=ENV,
        db_path=blocker / "audit.db",
        transport=ScriptedTransport(response()),
    )
    assert outcome.audit_id is None and outcome.llm.raw_json_valid
    assert any("SQLite" in warning for warning in outcome.warnings)


def make_record(**changes: object) -> AuditRecord:
    base = AuditRecord(
        file_name="a.py",
        model_name="m",
        provider="groq",
        prompt_version="v1.0",
        latency_ms=100.0,
        input_tokens=10,
        output_tokens=20,
        estimated_cost_usd=0.5,
        secrets_redacted=0,
        raw_json_valid=True,
        json_cleaned=False,
        retries=0,
        anchor_accuracy_pct=80.0,
        syntax_valid_after=True,
        issues_before=4,
        issues_after=1,
        security_before=1,
        security_after=0,
        issues_reduced_pct=75.0,
        gate_passed=True,
        gate_reason="ok",
        error=None,
    )
    return replace(base, **changes)


def test_summary_excludes_null_values(tmp_path: Path) -> None:
    database = tmp_path / "audit.db"
    empty = dict.fromkeys(
        ["latency_ms", "estimated_cost_usd", "anchor_accuracy_pct", "issues_before"]
    )
    assert save_audit(make_record(), database) == (1, None)
    assert save_audit(make_record(gate_passed=False, **empty), database) == (2, None)
    summary, error = summarize(database)
    assert error is None
    (row,) = summary
    assert (row["audits"], row["gate_pass_pct"]) == (2, 50)
    assert (row["avg_latency_ms"], row["avg_cost_usd"]) == (100, 0.5)
    assert (row["avg_anchor_accuracy_pct"], row["avg_issues_before"]) == (80, 4)


def test_manual_baseline_and_hostile_text_are_parameterized(tmp_path: Path) -> None:
    database = tmp_path / "audit.db"
    hostile = "a'); DROP TABLE audits;--.py"
    assert save_audit(make_record(file_name=hostile), database)[0] == 1
    assert save_manual_baseline(hostile, 25.5, 4, "nota", database) == (1, None)
    assert rows(database)[0]["file_name"] == hostile
    row_id, error = save_manual_baseline("a.py", -1, 0, db_path=database)
    assert row_id is None and "SQLite" in error


def test_corrupt_database_is_reported(tmp_path: Path) -> None:
    database = tmp_path / "audit.db"
    database.write_bytes(b"esto no es sqlite" * 100)
    assert save_audit(make_record(), database)[0] is None
    assert summarize(database)[0] == []


# --- Robustez del pipeline y telemetría ---


def test_failed_call_stores_observed_latency(tmp_path: Path) -> None:
    class SlowFailure:
        def call(self, _prompt: object) -> None:
            time.sleep(0.02)
            raise ProviderError("504")

    database = tmp_path / "audit.db"
    run_audit("x = 1\n", "x.py", "gemini", env=ENV, db_path=database, transport=SlowFailure())
    row = rows(database)[0]
    assert row["latency_ms"] > 0
    assert (row["input_tokens"], row["output_tokens"], row["estimated_cost_usd"]) == (None,) * 3
    (summary,), error = summarize(database)
    assert error is None
    assert (summary["audits"], summary["calls_measured"]) == (1, 0)


def test_summary_counts_measured_calls(tmp_path: Path) -> None:
    database = tmp_path / "audit.db"
    save_audit(make_record(), database)
    save_audit(make_record(input_tokens=None, output_tokens=None), database)
    (row,), _ = summarize(database)
    assert (row["audits"], row["calls_measured"]) == (2, 1)


@pytest.mark.parametrize(
    ("stage", "llm_ran"),
    [
        ("scrub_code", False),
        ("analyze_code", False),
        ("run_llm", False),
        ("evaluate_quality_gate", True),
        ("anchor_findings", True),
    ],
)
def test_unexpected_exception_never_escapes_the_pipeline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stage: str, llm_ran: bool
) -> None:
    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("detalle DUMMY-secreto")

    monkeypatch.setattr(pipeline, stage, explode)
    database = tmp_path / "audit.db"
    outcome = run_audit(
        "x = 1\n",
        "x.py",
        "groq",
        env=ENV,
        db_path=database,
        transport=ScriptedTransport(response()),
    )
    message = "Error inesperado en la auditoría (RuntimeError)"
    assert outcome.error == outcome.gate.gate_reason == message
    assert not outcome.gate.gate_passed and outcome.audit_id == 1
    assert (outcome.llm.input_tokens > 0) is llm_ran
    row = rows(database)[0]
    assert row["error"] == message
    assert "DUMMY" not in repr(outcome) + str(dict(row))


def test_unrecordable_audit_does_not_escape(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def explode(*_args: object) -> None:
        raise RuntimeError("detalle DUMMY")

    monkeypatch.setattr(pipeline, "save_audit", explode)
    outcome = run_audit(
        "x = 1\n",
        "x.py",
        "groq",
        env=ENV,
        db_path=tmp_path / "audit.db",
        transport=ScriptedTransport(response()),
    )
    assert outcome.audit_id is None
    assert any("RuntimeError" in warning for warning in outcome.warnings)
    assert "DUMMY" not in repr(outcome.warnings)


# --- CLI ---


def load_cli():
    spec = importlib.util.spec_from_file_location("cli", ROOT / "scripts" / "run_audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_prints_tool_names_and_no_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cli = load_cli()

    def fake_audit(code: str, name: str, entry: str):
        return run_audit(
            code,
            name,
            entry,
            env=ENV,
            db_path=tmp_path / "audit.db",
            transport=ScriptedTransport(response()),
        )

    monkeypatch.setattr(cli, "run_audit", fake_audit)
    sample = SAMPLES / "02_hardcoded_secrets_etl.py"
    assert cli.main(["--model", "groq", "--file", str(sample)]) == 0
    printed = capsys.readouterr().out
    assert "Bandit B105" in printed and "Ruff E711" in printed
    assert "RECHAZADO" in printed and "id de auditoría: 1" in printed
    assert all(secret not in printed for _, _, secret in SAMPLE_02_SECRETS)


def test_cli_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert load_cli().main(["--model", "groq", "--file", "no_existe.py"]) == 2
    assert "No se pudo leer" in capsys.readouterr().err


# --- DLP: claves "AQ." de Google (se arman por partes) ---


@pytest.mark.parametrize(
    "template",
    ['x = "{0}"\n', "x = '{0}'\n", "# VALUE={0}\n"],
)
def test_dlp_detects_short_aq_keys(template: str) -> None:
    secret = "A" + "Q.FAKE_DUMMY-01"
    result = scrub_code(template.format(secret))
    assert [item.secret_type for item in result.findings] == [SecretType.API_KEY]
    assert secret not in result.sanitized_code


def test_dlp_detects_long_aq_keys_anywhere() -> None:
    secret = "A" + "Q." + "FAKE_DUMMY_0123456789-" * 2
    result = scrub_code(f"enviar con {secret} ahora\n")
    assert result.count == 1 and secret not in result.sanitized_code


@pytest.mark.parametrize(
    "code",
    [
        'url = "FAQ.pagina2"\n',
        "answer = FAQ.Section1_Title\n",
        "value = AQ.max_value\n",
        "value = AQ.Base64Encoder()\n",
        "value = AQ.Version2\n",
        "x=AQ.Version2.name\n",
        "from AQ import thing\nvalue = obj.AQ.Version2Name\n",
        'name = "AQ.settings"\n',
    ],
)
def test_dlp_ignores_aq_lookalikes(code: str) -> None:
    assert scrub_code(code).findings == ()
