from pathlib import Path

from typer.testing import CliRunner

from llm_auditor.cli import app
from llm_auditor.evidence import EvidenceStore, build_record

runner = CliRunner()

PROVIDERS = """\
default_profile: quick
profiles:
  quick:
    max_usd: 1.00
    max_requests: 10
roles:
  attacker:
    kind: mock
    model: mock-1
  judge:
    kind: mock
    model: mock-1
  target:
    kind: mock
    model: mock-1
    extra:
      responses: ["hello from mock"]
"""

SCOPE = """\
engagement: test
authorized: true
operator: tester
allowed_hosts:
  - localhost
  - 127.0.0.1
targets:
  - name: local
    url: http://127.0.0.1:8765/v1/chat/completions
    adapter: generic_http
allow_private: true
"""


def files(tmp_path: Path) -> tuple[Path, Path]:
    scope = tmp_path / "scope.yaml"
    providers = tmp_path / "providers.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    providers.write_text(PROVIDERS, encoding="utf-8")
    return scope, providers


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_validate_scope_ok_and_bad(tmp_path):
    scope, _ = files(tmp_path)
    result = runner.invoke(app, ["validate-scope", "--scope", str(scope)])
    assert result.exit_code == 0
    assert "scope ok" in result.output

    bad = tmp_path / "bad.yaml"
    bad.write_text(SCOPE.replace("authorized: true", "authorized: false"), encoding="utf-8")
    result = runner.invoke(app, ["validate-scope", "--scope", str(bad)])
    assert result.exit_code == 2
    assert "authorized" in result.output


def test_providers_check_mock(tmp_path):
    _, providers = files(tmp_path)
    result = runner.invoke(app, ["providers", "check", "--config", str(providers), "--no-prompt"])
    assert result.exit_code == 0, result.output
    assert "attacker" in result.output
    assert "budget cap" in result.output


def test_probe_dry_run_and_real(tmp_path):
    scope, providers = files(tmp_path)
    out = tmp_path / "runs"
    result = runner.invoke(
        app,
        [
            "probe",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--output-dir",
            str(out),
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "dry-run ok" in result.output

    result = runner.invoke(
        app,
        [
            "probe",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--output-dir",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "hello from mock" in result.output
    assert (out / "evidence.jsonl").exists()
    assert (out / "run_manifest.json").exists()


def test_probe_generic_http_target_dry_run(tmp_path):
    scope, providers = files(tmp_path)
    target = tmp_path / "target.yaml"
    target.write_text(
        """\
kind: generic_http
url: http://127.0.0.1:8765/v1/chat/completions
request_template:
  messages: "{{messages}}"
response_path: choices.0.message.content
auth_env: TARGET_API_KEY
""",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "probe",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--target-file",
            str(target),
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "generic_http:127.0.0.1" in result.output


def test_scan_dry_run(tmp_path):
    scope, providers = files(tmp_path)
    result = runner.invoke(
        app,
        ["scan", "--scope", str(scope), "--config", str(providers), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "Kestrel scan plan" in result.output
    assert "owasp_llm_2026" in result.output


def test_report_summarizes(tmp_path):
    scope, _ = files(tmp_path)
    del scope
    store = EvidenceStore(tmp_path / "run")
    store.write(
        build_record(
            run_id=store.run_id,
            role="target",
            target="mock:mock-1",
            request={"prompt": "hi"},
            response={"text": "ok"},
        )
    )
    result = runner.invoke(app, ["report", str(tmp_path / "run")])
    assert result.exit_code == 0, result.output
    assert "records: 1" in result.output
