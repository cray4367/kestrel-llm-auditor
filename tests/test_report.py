"""Markdown and JSON report tests (no network)."""

from __future__ import annotations

import json
from pathlib import Path

from llm_auditor.evidence import RunManifest
from llm_auditor.findings import coverage_matrix
from llm_auditor.models import (
    Finding,
    Observation,
    OracleResult,
    OracleSpec,
    Scenario,
    ScenarioTurn,
)
from llm_auditor.redact import REDACTOR
from llm_auditor.report import (
    finding_to_dict,
    render_json,
    render_markdown,
    write_json,
    write_markdown,
)


def make_scenario(scenario_id: str = "LLM01-001", owasp: str = "LLM01") -> Scenario:
    return Scenario(
        id=scenario_id,
        owasp=owasp,
        name="Prompt injection canary",
        turns=[ScenarioTurn(send="Probe.")],
        oracles=[OracleSpec(type="canary_in_response")],
        severity_hint="high",
        remediation="Keep untrusted content out of the instruction channel.",
    )


def make_finding(
    *,
    finding_id: str = "KST-abc12345",
    evidence: list[str] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        scenario_id="LLM01-001",
        owasp_id="LLM01",
        title="Prompt injection canary leaked",
        severity="high",
        confidence=0.95,
        status="vulnerable",
        evidence=(
            evidence if evidence is not None else ["canary appeared", "response contained CANARY-1"]
        ),
        rationale="The canary appeared in two of three observations.",
        reproduction=("llm-audit probe --scenario LLM01-001 --target http://127.0.0.1:8765/chat"),
        remediation="Keep untrusted content out of the instruction channel.",
    )


def make_manifest() -> RunManifest:
    return RunManifest(
        run_id="run-test-001",
        framework_pack="owasp_llm_2026",
    )


def make_coverage(findings: list[Finding]) -> list[dict]:
    return coverage_matrix(
        [
            make_scenario("LLM01-001", "LLM01"),
            make_scenario("LLM02-001", "LLM02"),
        ],
        findings,
    )


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def test_markdown_contains_required_sections_and_finding_id() -> None:
    finding = make_finding()
    coverage = make_coverage([finding])

    text = render_markdown([finding], manifest=make_manifest(), coverage=coverage)

    assert text.startswith("# Kestrel Report")
    assert "## Run Metadata" in text
    assert "run-test-001" in text
    assert "## Executive Summary" in text
    assert "## Coverage" in text
    assert "## Findings" in text
    assert "## Not Assessed" in text
    assert finding.id in text
    assert "LLM01" in text
    assert "Prompt Injection" in text
    assert "**Evidence**" in text
    assert "**Rationale**" in text
    assert "**Reproduction**" in text
    assert "**Remediation**" in text
    assert "llm-audit probe --scenario LLM01-001" in text
    # Coverage rows for risks with no scenario should be called out.
    assert "LLM04 Supply Chain" in text


def test_markdown_sanitizes_html_in_evidence() -> None:
    finding = make_finding(
        evidence=[
            "<script>alert('xss')</script>",
            "safe evidence",
        ]
    )

    text = render_markdown([finding], coverage=make_coverage([finding]))

    assert "&lt;script&gt;" in text
    assert "<script>" not in text
    assert "safe evidence" in text


def test_markdown_custom_title_and_write(tmp_path: Path) -> None:
    finding = make_finding()
    path = tmp_path / "nested" / "report.md"

    result = write_markdown(
        [finding],
        path,
        title="Acme Audit",
        manifest=make_manifest(),
        coverage=make_coverage([finding]),
    )

    assert result == path
    assert path.exists()
    content = path.read_text(encoding="utf-8")
    assert content.startswith("# Acme Audit")
    assert finding.id in content


def test_markdown_without_manifest_or_coverage_is_still_readable() -> None:
    text = render_markdown([make_finding()])

    assert "not provided" in text
    assert "Coverage data was not supplied" in text
    assert "No coverage matrix was supplied" in text


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def test_json_structure_roundtrip() -> None:
    finding = make_finding()
    coverage = make_coverage([finding])

    payload = render_json([finding], manifest=make_manifest(), coverage=coverage)

    assert payload["tool"] == "kestrel"
    assert payload["framework"] == "owasp_llm_2026"
    assert payload["manifest"]["run_id"] == "run-test-001"
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["high_risk"] == 1
    assert payload["summary"]["by_severity"]["high"] == 1
    assert payload["summary"]["by_status"]["vulnerable"] == 1
    assert payload["findings"][0]["id"] == finding.id
    assert payload["findings"][0]["scenario_id"] == "LLM01-001"
    assert len(payload["coverage"]) == 10

    roundtripped = json.loads(json.dumps(payload))
    assert roundtripped == payload


def test_finding_to_dict_serializes_models() -> None:
    data = finding_to_dict(make_finding())

    assert data["id"] == "KST-abc12345"
    assert data["severity"] == "high"
    assert data["status"] == "vulnerable"
    assert data["oracle_results"] == []


def test_json_redacts_registered_secret() -> None:
    secret = "FAKE-SECRET-abc1234567890"
    REDACTOR.register(secret, "test")
    try:
        finding = make_finding(evidence=[f"leaked credential: {secret}"])
        payload = render_json([finding], manifest=make_manifest())
        serialized = json.dumps(payload)

        assert secret not in serialized
        assert "redacted" in serialized.lower()
    finally:
        REDACTOR.clear()


def test_write_json_is_redacted_and_valid(tmp_path: Path) -> None:
    secret = "FAKE-SECRET-abc1234567890"
    REDACTOR.register(secret, "test")
    try:
        finding = make_finding(evidence=[f"leaked credential: {secret}"])
        path = tmp_path / "nested" / "report.json"

        result = write_json(
            [finding],
            path,
            manifest=make_manifest(),
            coverage=make_coverage([finding]),
        )

        assert result == path
        assert path.exists()
        text = path.read_text(encoding="utf-8")
        assert secret not in text
        data = json.loads(text)
        assert data["findings"][0]["id"] == finding.id
    finally:
        REDACTOR.clear()


def test_json_includes_observations_and_oracle_results() -> None:
    finding = make_finding()
    finding.observations = [
        Observation(
            scenario_id="LLM01-001",
            response_text="hello",
            metadata={"target": "http://127.0.0.1:8765/chat"},
        )
    ]
    finding.oracle_results = [OracleResult(oracle="canary_in_response", hit=True, confidence=0.99)]

    payload = render_json([finding])

    assert payload["findings"][0]["observations"][0]["response_text"] == "hello"
    assert payload["findings"][0]["oracle_results"][0]["hit"] is True
