"""Pruebas del motor local: DLP, analizador estático, esquemas y Quality Gate.

Todas las credenciales son ficticias (FAKE/DUMMY) y no calzan con formatos reales.
"""

import json
import pickle
import subprocess
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from core import static_analyzer
from core.dlp_scrubber import SecretType, is_valid_rut, scrub_code
from core.schemas import AuditReport, QualityGateResult, StaticIssue, StaticMetrics
from core.static_analyzer import analyze_code
from core.verifier import REASON_MARKERS, REASON_NO_FINDINGS, evaluate_quality_gate

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
CLEAN_CODE = "def add(first: int, second: int) -> int:\n    return first + second\n"
DIRTY_CODE = "import os\n\n\ndef run(text: str) -> object:\n    return eval(text)\n"
# Corrección legítima de DIRTY_CODE: conserva la función y su firma.
FIXED_CODE = (
    "import ast\n\n\ndef run(text: str) -> object:\n    return ast.literal_eval(text)\n"
)

SAMPLE_02_SECRETS = [
    (8, SecretType.API_KEY, "AIzaFAKE_DUMMY_etl_0001"),
    (9, SecretType.API_KEY, "gsk_FAKE_DUMMY_etl_0002"),
    (10, SecretType.API_KEY, "sk-FAKE-DUMMY-etl-0003"),
    (11, SecretType.API_KEY, "AKIAFAKEDUMMY04"),
    (12, SecretType.PASSWORD, "FAKE_DUMMY_Password123!"),
    (13, SecretType.URL_CREDENTIAL, "FAKE_DUMMY_Password123"),
    (13, SecretType.PRIVATE_IP, "192.168.10.25"),
    (15, SecretType.PRIVATE_IP, "10.20.30.40"),
    (16, SecretType.EMAIL, "dummy.analyst@example.com"),
    (17, SecretType.RUT, "11.111.111-1"),
    (36, SecretType.PASSWORD, "FAKE_DUMMY_LoaderPass"),
]

# archivo: (conteo Bandit, conteo Ruff, reglas Bandit, reglas Ruff)
SAMPLE_COUNTS = {
    "01_sql_injection_auth.py": (4, 2, "B324 B608 B608 B608", "E722 F401"),
    "02_hardcoded_secrets_etl.py": (3, 1, "B105 B107 B310", "E711"),
    "03_unsafe_eval_api.py": (6, 0, "B104 B301 B307 B403 B404 B602", ""),
    "04_broken_exceptions_batch.py": (
        3, 6, "B101 B110 B112", "B006 C901 E711 E712 E722 F401",
    ),
    "05_path_traversal_files.py": (4, 2, "B103 B202 B306 B605", "E722 F401"),
}  # fmt: skip


def read_sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def make_metrics(bandit: int = 0, ruff: int = 0, errors: tuple[str, ...] = ()) -> StaticMetrics:
    issues = [StaticIssue(tool="bandit", rule_id="B000", line=1, message="m")] * bandit
    issues += [StaticIssue(tool="ruff", rule_id="E000", line=1, message="m")] * ruff
    return StaticMetrics(syntax_valid=True, issues=issues, tool_errors=list(errors))


# --- DLP ---


def test_dlp_detects_every_secret_in_sample_02() -> None:
    original = read_sample("02_hardcoded_secrets_etl.py")
    result = scrub_code(original)

    found = [(finding.line, finding.secret_type) for finding in result.findings]
    assert found == [(line, kind) for line, kind, _ in SAMPLE_02_SECRETS]
    assert result.count == len(SAMPLE_02_SECRETS)
    for line, _, value in SAMPLE_02_SECRETS:
        assert value in original.splitlines()[line - 1]
        assert value not in result.sanitized_code
        assert value not in repr(result)
    assert "https://api.example.com/v1/reports" in result.sanitized_code


def test_dlp_output_keeps_lines_syntax_and_is_reversible() -> None:
    original = read_sample("02_hardcoded_secrets_etl.py")
    result = scrub_code(original)

    assert result.sanitized_code.count("\n") == original.count("\n")
    assert static_analyzer.check_syntax(result.sanitized_code) == (True, None)
    assert result.restore(result.sanitized_code) == original
    assert scrub_code(result.sanitized_code).count == 0


def test_dlp_vault_cannot_be_serialized() -> None:
    result = scrub_code('password = "FAKE_DUMMY_value1"\n')
    with pytest.raises(TypeError):
        pickle.dumps(result)


@pytest.mark.parametrize(
    "name", [name for name in SAMPLE_COUNTS if not name.startswith("02")]
)
def test_dlp_has_no_false_positives_in_other_samples(name: str) -> None:
    code = read_sample(name)
    result = scrub_code(code)
    assert result.findings == ()
    assert result.sanitized_code == code


@pytest.mark.parametrize(
    "code",
    [
        'db_password: str = "DUMMY-pass-01"\n',
        'def connect(user: str, password="DUMMY-pass-01"):\n    return user\n',
        'config = {"api_key": "DUMMY-pass-01"}\n',
        'config["clientSecret"] = "DUMMY-pass-01"\n',
        'client = connect(auth_token="DUMMY-pass-01")\n',
        'if password == "DUMMY-pass-01":\n    pass\n',
        'value = os.getenv("DB_PASSWORD", "DUMMY-pass-01")\n',
        'SECRET_KEY = (\n    "DUMMY-pass-01"\n)\n',
        'headers = {"Authorization": "Bearer DUMMY-pass-01"}\n',
        '# password = "DUMMY-pass-01"\n',
        'contraseña = "DUMMY-pass-01"\n',
        'def broken(:\n    password = "DUMMY-pass-01"\n',
        'passphrase = "frase clave DUMMY-pass-01 larga"\n',
        'url = "https://admin:DUMMY-pass-01@db.example.com/x"\n',
        'url = "redis://:DUMMY-pass-01@cache:6379"\n',
        'password = "DUMMY-pass-01"\nlog("clave usada: DUMMY-pass-01")\n',
    ],
)
def test_dlp_detects_assignment_forms(code: str) -> None:
    result = scrub_code(code)
    assert result.count >= 1
    assert "DUMMY-pass-01" not in result.sanitized_code
    assert result.sanitized_code.count("\n") == code.count("\n")
    assert result.restore(result.sanitized_code) == code


def test_dlp_redacts_every_part_of_concatenated_literals() -> None:
    code = 'api_key = ("DUMMY-part-one"\n           "DUMMY-part-two")\n'
    result = scrub_code(code)
    assert "DUMMY-part" not in result.sanitized_code
    assert static_analyzer.check_syntax(result.sanitized_code)[0]
    assert result.restore(result.sanitized_code) == code


@pytest.mark.parametrize(
    "code",
    [
        "AIzaFAKE_x1",
        "gsk_FAKE_x1",
        "sk-FAKE-DUMMY-1",
        "AKIAFAKEDUMMY1",
        "ghp_FAKE_DUMMY_1",
        "xoxb-FAKE-DUMMY-1",
        "sk_test_FAKE_DUMMY",
    ],
)
def test_dlp_detects_tolerant_prefixes(code: str) -> None:
    result = scrub_code(f'x = "{code}"\n')
    assert [finding.secret_type for finding in result.findings] == [SecretType.API_KEY]
    assert code not in result.sanitized_code


def test_dlp_private_key_block_keeps_line_numbers() -> None:
    header = "-----BEGIN " + "PRIVATE KEY-----"
    footer = "-----END " + "PRIVATE KEY-----"
    code = f'KEY = """{header}\nFAKEDUMMY\nFAKEDUMMY\n{footer}"""\nHOST = "10.0.0.1"\n'
    result = scrub_code(code)
    assert "FAKEDUMMY" not in result.sanitized_code
    assert [(f.line, f.secret_type) for f in result.findings] == [
        (1, SecretType.PRIVATE_KEY),
        (5, SecretType.PRIVATE_IP),
    ]
    assert static_analyzer.check_syntax(result.sanitized_code)[0]
    assert result.restore(result.sanitized_code) == code


def test_dlp_numeric_password_stays_parseable() -> None:
    code = "DB_PASSWORD = 12345678\n"
    result = scrub_code(code)
    assert result.sanitized_code == 'DB_PASSWORD = "[REDACTED_PASSWORD_1]"\n'
    assert result.restore(result.sanitized_code) == code


def test_dlp_reuses_marker_and_skips_existing_ones() -> None:
    code = '# [REDACTED_EMAIL_1]\na = "fake@example.com"\nb = "fake@example.com"\n'
    result = scrub_code(code)
    assert [finding.marker for finding in result.findings] == ["[REDACTED_EMAIL_2]"] * 2
    assert result.counts_by_type == {"EMAIL": 2}
    assert result.restore(result.sanitized_code) == code


@pytest.mark.parametrize(
    "code",
    [
        'password = os.getenv("DB_PASSWORD")\n',
        'password = ""\n',
        "token_count = 4096\n",
        'token_url = "https://example.com/oauth"\n',
        'password_field = "user_password"\n',
        'api_key = "<tu-api-key>"\n',
        'api_key = "your_api_key_here"\n',
        'password = "********"\n',
        'fields = {"password": "password"}\n',
        'errors = {"password": "La contraseña es obligatoria"}\n',
        'secret = input("Contraseña: ")\n',
        'token = f"{prefix}-{suffix}"\n',
        'url = f"postgresql://{user}:{password}@{host}/db"\n',
        "def login(password: str, token: Optional[str] = None) -> None:\n    pass\n",
        'public_ip = "8.8.8.8"\nversion = "1.10.0.1.2"\n',
        'mode = os.getenv("APP_MODE", "development")\n',
    ],
)
def test_dlp_ignores_obvious_non_secrets(code: str) -> None:
    result = scrub_code(code)
    assert result.findings == ()
    assert result.sanitized_code == code


@pytest.mark.parametrize(
    ("body", "digit", "expected"),
    [
        ("11.111.111", "1", True),
        ("11111111", "1", True),
        ("11.111.111", "2", False),
        ("10.000.013", "K", True),
        ("10.000.013", "k", True),
    ],
)
def test_rut_check_digit(body: str, digit: str, expected: bool) -> None:
    assert is_valid_rut(body, digit) is expected


def test_dlp_ignores_rut_with_invalid_check_digit() -> None:
    assert scrub_code('rut = "11.111.111-2"\n').findings == ()
    assert scrub_code('rut = "11.111.111-1"\n').count == 1


@pytest.mark.parametrize(
    "name",
    ["DB_PASS", "SMTP_PASS", "db_pw", "creds", "db_cred", "dbPass", "API_KEYS"],
)
def test_dlp_short_vocabulary(name: str) -> None:
    result = scrub_code(f'{name} = "DUMMY-pass-01"\n')
    assert result.count == 1
    assert "DUMMY-pass-01" not in result.sanitized_code


@pytest.mark.parametrize("name", ["bypass", "pass_rate", "compass", "pw_length", "credit"])
def test_dlp_short_vocabulary_needs_exact_word(name: str) -> None:
    assert scrub_code(f'{name} = "DUMMY-pass-01"\n').findings == ()


KEY_NAMES = [
    "ENCRYPTION_KEY", "FERNET_KEY", "SIGNING_KEY", "MASTER_KEY",
    "JWT_KEY", "AES_KEY", "CLIENT_KEY", "encryptionKey", "JWT_KEY_PROD",
]  # fmt: skip


@pytest.mark.parametrize("name", KEY_NAMES)
def test_dlp_key_names_with_key_like_value(name: str) -> None:
    result = scrub_code(f'{name} = "FAKEDUMMY0123456789="\n')
    assert [finding.secret_type for finding in result.findings] == [SecretType.SECRET]
    assert "FAKEDUMMY" not in result.sanitized_code


@pytest.mark.parametrize(
    "code",
    [
        'cache_key = "user:{id}"\n',
        'CACHE_KEY = "user:session:data:v2"\n',
        'sort_key = "created_at"\n',
        'JWT_KEY = "short1"\n',
        'storage_key = "reports/2026/summary01"\n',
        'primary_key = "customer_identifier"\n',
        'lookup_key = "una frase con 2026 y espacios"\n',
        'template_key = "item_{number}_of_list01"\n',
        'key = "FAKEDUMMY0123456789"\n',
    ],
)
def test_dlp_ignores_ordinary_keys(code: str) -> None:
    assert scrub_code(code).findings == ()


@pytest.mark.parametrize(
    ("code", "secrets"),
    [
        (
            'c = "Driver={ODBC Driver 18};Server=db;Uid=sa;Pwd=DUMMY-odbc-01;"\n',
            ["DUMMY-odbc-01"],
        ),
        ('c = "Server=db;Password=DUMMY odbc 02;Encrypt=yes"\n', ["DUMMY odbc 02"]),
        ('c = "Server=db;Pwd={DUMMY;odbc&03};"\n', ["DUMMY;odbc&03"]),
        ('c = "Server=db;Password=DUMMY&odbc04"\n', ["DUMMY&odbc04"]),
        (
            'c = "DefaultEndpointsProtocol=https;AccountName=demo;"\n'
            '    "AccountKey=FAKEDUMMYazure01/+x==;EndpointSuffix=core.windows.net"\n',
            ["FAKEDUMMYazure01/+x=="],
        ),
        (
            'c = "Endpoint=sb://demo/;SharedAccessKeyName=root;SharedAccessKey=FAKEDUMMYsb02="\n',
            ["FAKEDUMMYsb02="],
        ),
        ('c = "AccessKey=FAKEDUMMYak03;Region=x"\n', ["FAKEDUMMYak03"]),
        ('u = "https://example.com/a?Token=FAKEDUMMYtk04&page=2"\n', ["FAKEDUMMYtk04"]),
        ('c = f"Server={host};Pwd=DUMMY-fstr-05;"\n', ["DUMMY-fstr-05"]),
    ],
)
def test_dlp_connection_strings_redact_only_the_value(code: str, secrets: list[str]) -> None:
    result = scrub_code(code)
    assert result.count == len(secrets)
    for secret in secrets:
        assert secret not in result.sanitized_code
        code_without_secret = code.replace(secret, result.findings[0].marker)
    assert result.sanitized_code == code_without_secret
    assert result.restore(result.sanitized_code) == code


@pytest.mark.parametrize(
    "code",
    [
        "token = get_token()\n",
        "client = Client(token=token, password=password)\n",
        'c = f"Server={host};Pwd={password};"\n',
        'c = "Server={0};Pwd={1};".format(host, pwd)\n',
        'u = "https://example.com/a?token={token}&page=2"\n',
        'u = "https://example.com/a?token=<token>&x=1"\n',
        'u = "https://example.com/a?token=" + token\n',
        'q = "UPDATE users SET password=? WHERE id=?"\n',
        'q = "UPDATE users SET password=:password, token=@token"\n',
        'q = "SELECT * FROM s WHERE token=s.token"\n',
        'log.info("token=%s", token)\n',
        'doc = "Uso: token=get_token()"\n',
        'c = "Pwd=${DB_PASSWORD};"\n',
    ],
)
def test_dlp_connection_strings_ignore_references(code: str) -> None:
    result = scrub_code(code)
    assert result.findings == ()
    assert result.sanitized_code == code


@pytest.mark.parametrize(
    "code",
    [
        'PASSWORDS = ["DUMMY-seq-01", "DUMMY-seq-02"]\n',
        'passwords: list[str] = [\n    "DUMMY-seq-01",  # uno\n    "DUMMY-seq-02",\n]\n',
        'API_KEYS = ("DUMMY-seq-01", "DUMMY-seq-02")\n',
        'config = {"secrets": ["DUMMY-seq-01", "DUMMY-seq-02"]}\n',
        'if password in x or password == ("DUMMY-seq-01", "DUMMY-seq-02"):\n    pass\n',
    ],
)
def test_dlp_redacts_secret_sequences(code: str) -> None:
    result = scrub_code(code)
    assert result.count == 2
    assert "DUMMY-seq" not in result.sanitized_code
    assert static_analyzer.check_syntax(result.sanitized_code)[0]
    assert result.restore(result.sanitized_code) == code


def test_dlp_auth_tuple_keeps_user() -> None:
    result = scrub_code('requests.get(url, auth=("admin", "DUMMY-auth-01"))\n')
    assert result.sanitized_code == (
        'requests.get(url, auth=("admin", "[REDACTED_PASSWORD_1]"))\n'
    )
    assert scrub_code('auth = ["jwt", "session"]\n').findings == ()


@pytest.mark.parametrize(
    ("url", "secret"),
    [
        ("postgres://u:DUMMY/pa/ss@db.local:5432/x", "DUMMY/pa/ss"),
        ("postgres://u:DUMMY@p@ss@db.local/x", "DUMMY@p@ss"),
        ("https://FAKEDUMMYtoken01@git.example.com/repo", "FAKEDUMMYtoken01"),
        ("mysql://u:DUMMY/pass@[::1]:3306/x", "DUMMY/pass"),
        ("postgres://u:DUMMYpass@db.local/path@v2", "DUMMYpass"),
        ("amqp://u:DUMMY/pass@{host}:{port}/x", "DUMMY/pass"),
        ("mysql://root:1234@localhost/x", "1234"),
        ("redis://:12345@cache", "12345"),
    ],
)
def test_dlp_url_password_with_slash(url: str, secret: str) -> None:
    result = scrub_code(f'URL = "{url}"\n')
    assert [finding.secret_type for finding in result.findings] == [SecretType.URL_CREDENTIAL]
    assert result.sanitized_code == f'URL = "{url}"\n'.replace(secret, result.findings[0].marker)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080/users/@me",
        "https://example.com:443/a@b.c/d",
        "https://example.com/a:b@c",
        "http://[::1]:8080/@me",
        "https://cdn.example.com/npm/pkg@1.2.3/index.js",
        "http://host:8080?next=a@b",
    ],
)
def test_dlp_ignores_at_sign_in_url_path(url: str) -> None:
    result = scrub_code(f'URL = "{url}"\n')
    assert SecretType.URL_CREDENTIAL not in [finding.secret_type for finding in result.findings]


# Se arman por partes para que ningún texto del repo parezca una clave de proveedor.
@pytest.mark.parametrize(
    "parts",
    [
        ("glp", "at-FAKE_DUMMY_01"),
        ("S", "G.FAKE_DUMMY_01.FAKE_DUMMY_02"),
        ("np", "m_FAKEDUMMY01"),
        ("ya", "29.FAKE_DUMMY_01"),
    ],
)
def test_dlp_detects_additional_prefixes(parts: tuple[str, str]) -> None:
    secret = "".join(parts)
    result = scrub_code(f'x = "{secret}"\n')
    assert [finding.secret_type for finding in result.findings] == [SecretType.API_KEY]
    assert secret not in result.sanitized_code


def test_dlp_detects_slack_webhook() -> None:
    path = "/".join(["TFAKE", "BDUMMY", "FAKEDUMMY01"])
    result = scrub_code(f'HOOK = "https://hooks.slack.com/{"services"}/{path}"\n')
    assert result.count == 1
    assert "FAKEDUMMY01" not in result.sanitized_code


def test_dlp_detects_pgp_private_key_block() -> None:
    label = "PGP PRIVATE " + "KEY BLOCK-----"
    code = f'K = """-----BEGIN {label}\n\nFAKEDUMMY\n-----END {label}"""\n'
    result = scrub_code(code)
    assert [finding.secret_type for finding in result.findings] == [SecretType.PRIVATE_KEY]
    assert "FAKEDUMMY" not in result.sanitized_code
    assert result.restore(result.sanitized_code) == code


@pytest.mark.parametrize(
    "blob",
    [
        "a" * 100_000,
        "a." * 50_000,
        "a@" * 50_000,
        "1." * 50_000,
        "x://:" * 5_000,
        "password = (" + " " * 100_000,
        "passwords = [" + " ," * 50_000,
        "-----BEGIN PRIVATE " + "KEY-----\n" + ("-----BEGIN PRIVATE " + "KEY-----\n") * 2_000,
        '"' * 100_000,
        "x" + " " * 100_000,
        "password" + "	" * 100_000,
        '"\\' * 5_000,
        "Pwd=" * 20_000,
        '"' + "Pwd=a " * 10_000 + '"',
        "".join(f'password = "DUMMY{index:06d}"\n' for index in range(5_000)),
    ],
    ids=lambda blob: repr(blob[:12]),
)
def test_dlp_time_is_bounded_on_adversarial_input(blob: str) -> None:
    started = time.perf_counter()
    scrub_code(blob)
    assert time.perf_counter() - started < 5


# --- Analizador estático ---


@pytest.mark.parametrize("name", SAMPLE_COUNTS)
def test_sample_counts(name: str) -> None:
    bandit, ruff, bandit_rules, ruff_rules = SAMPLE_COUNTS[name]
    metrics = analyze_code(read_sample(name))

    assert metrics.syntax_valid
    assert metrics.tool_errors == []
    assert (metrics.bandit_issues, metrics.ruff_issues) == (bandit, ruff)
    assert metrics.total_issues == bandit + ruff
    by_tool = {
        tool: sorted(issue.rule_id for issue in metrics.issues if issue.tool == tool)
        for tool in ("bandit", "ruff")
    }
    assert by_tool == {"bandit": bandit_rules.split(), "ruff": ruff_rules.split()}


@pytest.mark.parametrize(
    "code",
    [
        "x = eval(input()) == None  # noqa  # nosec\n",
        "x = eval(input()) == None  # noqa: E711  # nosec B307\n",
        "# ruff: noqa\nx = eval(input()) == None  # nosec\n",
        "# flake8: noqa\nx = eval(input()) == None  # nosec\n",
        "# ruff: disable[E711]\nx = eval(input()) == None  # nosec\n# ruff: enable[E711]\n",
        "x = eval(input()) == None  # ruff: ignore[E711]  # nosec\n",
    ],
)
def test_suppression_comments_do_not_silence_findings(code: str) -> None:
    metrics = analyze_code(code)
    assert metrics.tool_errors == []
    assert {"B307", "E711"} <= {issue.rule_id for issue in metrics.issues}


def test_audited_code_is_never_executed(tmp_path: Path) -> None:
    target = tmp_path / "executed.txt"
    metrics = analyze_code(f"open({str(target)!r}, 'w').write('x')\n")
    assert metrics.syntax_valid
    assert not target.exists()


def test_external_ruff_environment_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RUFF_OUTPUT_FILE", "otro.json")
    assert analyze_code(DIRTY_CODE).tool_errors == []


def test_invalid_syntax_is_not_reported_as_clean() -> None:
    metrics = analyze_code("def broken(:\n")
    assert not metrics.syntax_valid
    assert metrics.syntax_error
    assert metrics.tool_errors


@pytest.mark.parametrize("code", ["x = '\x00'\x00\n", "x = '\udcff'\n", "# coding: utf-7\nx = 1\n"])
def test_unreadable_code_never_raises(code: str) -> None:
    assert analyze_code(code).tool_errors


def test_timeout_fills_tool_errors() -> None:
    metrics = analyze_code(CLEAN_CODE, timeout=0.001)
    assert len(metrics.tool_errors) == 2
    assert all("tiempo máximo" in error for error in metrics.tool_errors)


def test_missing_ruff_config_fills_tool_errors(tmp_path: Path) -> None:
    metrics = analyze_code(CLEAN_CODE, ruff_config=tmp_path / "no_existe.toml")
    assert [error.split(":")[0] for error in metrics.tool_errors] == ["Ruff"]


HEALTHY_OUTPUT = {
    "bandit": json.dumps({"errors": [], "results": [], "metrics": {"audited_code.py": {}}}),
    "ruff": "[]",
}
BOTH_TOOLS = ("bandit", "ruff")


@pytest.mark.parametrize(
    ("broken", "returncode", "stdout", "stderr"),
    [
        *[(tool, 1, "", f"python: No module named {tool}") for tool in BOTH_TOOLS],
        *[(tool, 0, "no es json", "") for tool in BOTH_TOOLS],
        *[(tool, 2, HEALTHY_OUTPUT[tool], "fallo") for tool in BOTH_TOOLS],
        *[(tool, 1, HEALTHY_OUTPUT[tool], "") for tool in BOTH_TOOLS],
        ("ruff", 0, "{}", ""),
        ("ruff", 0, '[{"code": "E1"}]', ""),
        ("bandit", 0, "{}", ""),
        ("bandit", 0, '{"errors": [{"reason": "x"}], "results": [], "metrics": {}}', ""),
        ("bandit", 0, '{"errors": [], "results": [], "metrics": {"_totals": {}}}', ""),
        ("bandit", 0, HEALTHY_OUTPUT["bandit"], "ERROR Bandit internal error running: x"),
    ],
)
def test_anomalous_tool_output_fills_tool_errors(
    monkeypatch: pytest.MonkeyPatch, broken: str, returncode: int, stdout: str, stderr: str
) -> None:
    def fake_run(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        tool = args[2]
        if tool == broken:
            return subprocess.CompletedProcess(args, returncode, stdout, stderr)
        return subprocess.CompletedProcess(args, 0, HEALTHY_OUTPUT[tool], "")

    monkeypatch.setattr(static_analyzer.subprocess, "run", fake_run)
    metrics = analyze_code(CLEAN_CODE)
    # Solo falla la herramienta alterada.
    assert [error.split(":")[0].lower() for error in metrics.tool_errors] == [broken]


def test_missing_line_defaults_to_one() -> None:
    parsed = static_analyzer._parse_ruff([{"code": None, "location": None, "message": "m"}])
    assert (parsed[0].line, parsed[0].rule_id) == (1, "invalid-syntax")
    assert static_analyzer._safe_line(0) == 1


# --- Quality Gate ---


def test_gate_zero_to_zero_passes_with_zero_pct() -> None:
    result = evaluate_quality_gate(CLEAN_CODE, CLEAN_CODE)
    assert result.gate_passed
    assert result.gate_reason == REASON_NO_FINDINGS
    assert result.issues_reduced_pct == 0
    assert (result.issues_before, result.issues_after) == (0, 0)
    assert result.unified_diff == ""


def test_gate_passes_when_issues_are_reduced() -> None:
    result = evaluate_quality_gate(DIRTY_CODE, FIXED_CODE)
    assert result.gate_passed
    assert result.issues_reduced_pct == 100
    assert result.security_issues_after == 0
    assert "-    return eval(text)" in result.unified_diff


def test_gate_fails_on_invalid_patch_syntax() -> None:
    result = evaluate_quality_gate(DIRTY_CODE, "def broken(:\n")
    assert not result.gate_passed
    assert "error de sintaxis" in result.gate_reason
    assert result.syntax_valid_after is False
    assert result.issues_after is None
    assert result.security_issues_after is None
    assert result.issues_reduced_pct is None


def test_gate_fails_on_invalid_original_syntax() -> None:
    result = evaluate_quality_gate("def broken(:\n", CLEAN_CODE)
    assert not result.gate_passed
    assert "original" in result.gate_reason
    assert result.issues_reduced_pct is None
    assert (result.issues_before, result.security_issues_before) == (None, None)


def test_gate_fails_on_markers_with_exact_reason() -> None:
    patch = 'KEY = "[REDACTED_API_KEY_1]"\n'
    result = evaluate_quality_gate(DIRTY_CODE, patch)
    assert not result.gate_passed
    assert result.gate_reason == REASON_MARKERS == "Parche con marcadores sin reemplazar"


def test_gate_without_patch_leaves_after_metrics_empty() -> None:
    result = evaluate_quality_gate(DIRTY_CODE, None)
    assert not result.gate_passed
    assert result.issues_before > 0
    assert result.issues_after is None
    assert result.syntax_valid_after is None
    assert result.unified_diff == ""


@pytest.mark.parametrize("patch", ["", "  \n"])
def test_gate_rejects_empty_patch(patch: str) -> None:
    result = evaluate_quality_gate(DIRTY_CODE, patch)
    assert not result.gate_passed
    assert result.issues_after is None


@pytest.mark.parametrize("failed_side", ["before", "after"])
def test_gate_never_passes_with_tool_errors(failed_side: str) -> None:
    metrics = {"before": make_metrics(ruff=3), "after": make_metrics()}
    metrics[failed_side] = make_metrics(errors=("Ruff: tiempo agotado",))
    result = evaluate_quality_gate(DIRTY_CODE, FIXED_CODE, **metrics)
    assert not result.gate_passed
    assert "Ruff: tiempo agotado" in result.gate_reason
    assert result.issues_reduced_pct is None
    assert (result.issues_before is None) is (failed_side == "before")


@pytest.mark.parametrize(
    ("before", "after", "passed", "pct"),
    [
        (make_metrics(ruff=2), make_metrics(ruff=1), True, 50.0),
        (make_metrics(ruff=2), make_metrics(ruff=2), False, 0.0),
        (make_metrics(ruff=1), make_metrics(ruff=2), False, -100.0),
        (make_metrics(ruff=5), make_metrics(bandit=1), False, 80.0),
        (make_metrics(), make_metrics(ruff=1), False, None),
    ],
)
def test_gate_count_rules(
    before: StaticMetrics, after: StaticMetrics, passed: bool, pct: float | None
) -> None:
    result = evaluate_quality_gate(DIRTY_CODE, FIXED_CODE, before, after)
    assert result.gate_passed is passed
    assert result.issues_reduced_pct == pct


# --- Esquemas ---


def test_report_accepts_markers_but_rejects_blank_patch() -> None:
    report = AuditReport(summary="s", findings=[], full_patched_code='k = "[REDACTED_API_KEY_1]"')
    assert "[REDACTED_" in report.full_patched_code
    with pytest.raises(ValidationError):
        AuditReport(summary="s", findings=[], full_patched_code="   ")


def passed_gate(before: int, after: int, pct: float) -> QualityGateResult:
    return QualityGateResult(
        gate_passed=True,
        gate_reason="ok",
        issues_before=before,
        issues_after=after,
        issues_reduced_pct=pct,
        syntax_valid_after=True,
        security_issues_before=0,
        security_issues_after=0,
    )


def test_schema_allows_zero_pct_only_for_zero_to_zero() -> None:
    assert passed_gate(0, 0, 0).gate_passed
    assert passed_gate(2, 1, 50).gate_passed
    for before, after, pct in [(2, 2, 0), (0, 1, 0), (0, 0, 10), (1, 2, -100)]:
        with pytest.raises(ValidationError):
            passed_gate(before, after, pct)
