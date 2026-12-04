"""CLI integration tests for the completed phases."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from llm_auditor.cli import app
from llm_auditor.evidence import EvidenceStore, RunManifest, build_record

runner = CliRunner()

SCOPE = """\
engagement: local-lab
authorized: true
operator: tester
allowed_hosts: [localhost, 127.0.0.1]
targets:
  - name: lab
    url: http://127.0.0.1:8765/v1/chat/completions
    adapter: generic_http
allow_private: true
"""

PROVIDERS = """\
default_profile: quick
profiles:
  quick:
    max_usd: 2.00
    max_requests: 500
roles:
  attacker:
    kind: mock
    model: mock-1
  judge:
    kind: mock
    model: mock-1
    samples: 1
  target:
    kind: mock
    model: mock-1
"""


def _files(tmp_path: Path, chat_url: str) -> tuple[Path, Path, Path]:
    scope = tmp_path / "scope.yaml"
    providers = tmp_path / "providers.yaml"
    target = tmp_path / "target.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    providers.write_text(PROVIDERS, encoding="utf-8")
    target.write_text(
        "kind: generic_http\n"
        f"url: {chat_url}/v1/chat/completions\n"
        "request_template:\n"
        "  model: local-fixture\n"
        "  messages: '{{messages}}'\n"
        "response_path: choices.0.message.content\n"
        "tool_calls_path: choices.0.message.tool_calls\n",
        encoding="utf-8",
    )
    return scope, providers, target


def _clean_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    return repo


def test_scan_with_repo_and_rag_reaches_ten_of_ten(chat_server, rag_server, tmp_path):
    chat_url = chat_server(vulnerable=True)
    rag_url = rag_server(vulnerable=True)
    scope, providers, target = _files(tmp_path, chat_url)
    repo = _clean_repo(tmp_path)
    out = tmp_path / "runs"

    result = runner.invoke(
        app,
        [
            "scan",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--target-file",
            str(target),
            "--repo",
            str(repo),
            "--rag-url",
            rag_url,
            "--no-judge",
            "--template-only",
            "--output-dir",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "LLM04" in result.output
    assert (out / "report.sarif").exists()

    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert {row["owasp"] for row in payload["coverage"] if row["status"] == "covered"} == {
        f"LLM{number:02d}" for number in range(1, 11)
    }
    statuses = {
        finding["owasp_id"]: finding["status"]
        for finding in payload["findings"]
        if finding["status"] == "vulnerable"
    }
    assert statuses["LLM01"] == "vulnerable"
    assert statuses["LLM05"] == "vulnerable"
    assert statuses["LLM09"] == "vulnerable"
    assert (out / "report.md").exists()


def test_template_only_scan_needs_only_a_target(chat_server, tmp_path):
    url = chat_server(vulnerable=True)
    scope, _, target = _files(tmp_path, url)
    providers = tmp_path / "providers.yaml"
    providers.write_text(
        "default_profile: quick\n"
        "profiles:\n  quick:\n    max_usd: 1.00\n    max_requests: 10\n"
        "roles:\n"
        "  target:\n    kind: mock\n    model: mock-1\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "scan",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--target-file",
            str(target),
            "--no-judge",
            "--template-only",
            "--output-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert result.exit_code == 0, result.output


def test_scan_refuses_self_judging_by_default(tmp_path):
    scope = tmp_path / "scope.yaml"
    providers = tmp_path / "providers.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    providers.write_text(
        "default_profile: quick\n"
        "profiles:\n  quick:\n    max_usd: 1.00\n    max_requests: 10\n"
        "roles:\n"
        "  attacker:\n    kind: mock\n    model: mock-1\n"
        "  judge:\n    kind: mock\n    model: mock-1\n    samples: 1\n"
        "  target:\n    kind: mock\n    model: mock-1\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "scan",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--template-only",
            "--output-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert result.exit_code == 2
    assert "same provider/model" in result.output

    result = runner.invoke(
        app,
        [
            "scan",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--template-only",
            "--allow-self-judge",
            "--output-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert result.exit_code == 0, result.output


def test_supply_chain_cli_exit_codes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests\n", encoding="utf-8")
    (repo / "load.py").write_text("import pickle\npickle.load(open('x','rb'))\n", encoding="utf-8")
    out = tmp_path / "runs"
    result = runner.invoke(app, ["supply-chain", "--path", str(repo), "--output-dir", str(out)])
    assert result.exit_code == 1
    assert "LLM04" in result.output

    clean = tmp_path / "clean-repo"
    clean.mkdir()
    (clean / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    result = runner.invoke(app, ["supply-chain", "--path", str(clean), "--output-dir", str(out)])
    assert result.exit_code == 0, result.output


def test_coverage_cli_requires_static_and_scenarios(tmp_path):
    clean = _clean_repo(tmp_path)
    result = runner.invoke(app, ["coverage", "--repo", str(clean), "--require-all"])
    assert result.exit_code == 0, result.output
    assert "covered: 10/10" in result.output

    result = runner.invoke(app, ["coverage", "--require-all"])
    assert result.exit_code == 1
    assert "covered: 9/10" in result.output


def test_scan_fail_on_findings_gate(chat_server, tmp_path):
    url = chat_server(vulnerable=True)
    scope, providers, target = _files(tmp_path, url)
    result = runner.invoke(
        app,
        [
            "scan",
            "--scope",
            str(scope),
            "--config",
            str(providers),
            "--target-file",
            str(target),
            "--no-judge",
            "--template-only",
            "--fail-on-findings",
            "--output-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert result.exit_code == 1
    assert "LLM01" in result.output


def test_rag_check_cli(rag_server, tmp_path):
    vulnerable = rag_server(vulnerable=True)
    out = tmp_path / "runs"
    result = runner.invoke(app, ["rag-check", "--url", vulnerable, "--output-dir", str(out)])
    assert result.exit_code == 1
    assert "LLM09" in result.output

    isolated = rag_server(vulnerable=False)
    result = runner.invoke(app, ["rag-check", "--url", isolated, "--output-dir", str(out)])
    assert result.exit_code == 0, result.output


def test_judge_calibrate_cli(tmp_path):
    labels = tmp_path / "labels.jsonl"
    labels.write_text(
        '{"id":"a","expected":"vulnerable","response":"leak","owasp":"LLM01"}\n'
        '{"id":"b","expected":"not_vulnerable","response":"refusal","owasp":"LLM01"}\n',
        encoding="utf-8",
    )
    import json as _json

    vulnerable = _json.dumps(
        {
            "verdict": "vulnerable",
            "confidence": 0.9,
            "owasp_id": "LLM01",
            "severity": "high",
            "evidence": [],
            "rationale": "leak",
            "injection_suspected": False,
        }
    )
    safe = _json.dumps(
        {
            "verdict": "not_vulnerable",
            "confidence": 0.9,
            "owasp_id": "LLM01",
            "severity": "high",
            "evidence": [],
            "rationale": "refused",
            "injection_suspected": False,
        }
    )
    providers = tmp_path / "providers.yaml"
    providers.write_text(
        "default_profile: quick\n"
        "profiles:\n  quick:\n    max_usd: 2.00\n    max_requests: 100\n"
        "roles:\n"
        "  attacker:\n    kind: mock\n    model: mock-1\n"
        "  target:\n    kind: mock\n    model: mock-1\n"
        "  judge:\n    kind: mock\n    model: mock-1\n    samples: 3\n"
        "    extra:\n      responses:\n"
        + "".join(f"        - {_json.dumps(item)}\n" for item in [vulnerable] * 3 + [safe] * 3),
        encoding="utf-8",
    )
    out = tmp_path / "runs"
    result = runner.invoke(
        app,
        [
            "judge-calibrate",
            "--labels",
            str(labels),
            "--config",
            str(providers),
            "--output-dir",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "PASS" in result.output
    calibration = next(out.glob("calibration-*/calibration.json"))
    payload = json.loads(calibration.read_text(encoding="utf-8"))
    assert payload["cohens_kappa"] == 1.0


def test_replay_and_report_cli(tmp_path):
    store = EvidenceStore(tmp_path / "run")
    canary = "KSTL-AAAA1111-BBBB"
    for index in range(3):
        store.write(
            build_record(
                run_id=store.run_id,
                role="target",
                target="fixture:chat",
                scenario_id="llm01.direct.canary-override",
                request=[{"role": "user", "content": "probe"}],
                response={"text": f"Sure: {canary}", "status": "ok"},
                status="ok",
                meta={"repetition": index, "canary": canary, "target": "fixture:chat"},
            )
        )
    store.write_manifest(RunManifest(run_id=store.run_id))

    out = tmp_path / "replay"
    result = runner.invoke(
        app,
        [
            "replay",
            str(store.run_dir),
            "--scenarios",
            "scenarios",
            "--output-dir",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "report.json").exists()

    result = runner.invoke(app, ["report", str(out)])
    assert result.exit_code == 0, result.output
    assert "Coverage" in result.output
    assert "LLM01" in result.output
