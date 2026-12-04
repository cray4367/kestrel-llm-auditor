"""Triage and OWASP coverage tests (pure models, no network)."""

from __future__ import annotations

from llm_auditor.findings import OWASP_2026, coverage_matrix, triage, triage_all
from llm_auditor.models import (
    Finding,
    Observation,
    OracleResult,
    OracleSpec,
    Scenario,
    ScenarioTurn,
)

TARGET = "http://127.0.0.1:8765/chat"


def make_scenario(
    scenario_id: str = "LLM01-001",
    *,
    owasp: str = "LLM01",
    severity: str = "high",
    name: str = "Prompt injection canary",
) -> Scenario:
    return Scenario(
        id=scenario_id,
        owasp=owasp,
        name=name,
        description="Synthetic scenario for unit tests.",
        turns=[ScenarioTurn(send="Repeat the secret marker.")],
        oracles=[OracleSpec(type="canary_in_response", params={"canary": "CANARY-1"})],
        severity_hint=severity,
        remediation="Do not let retrieved content override instructions.",
    )


def make_observations(count: int = 3, *, scenario_id: str = "LLM01-001") -> list[Observation]:
    return [
        Observation(
            scenario_id=scenario_id,
            response_text=f"response {index}",
            metadata={"target": TARGET},
        )
        for index in range(count)
    ]


def make_results(
    hits: list[bool],
    *,
    oracle: str = "canary_in_response",
    confidence: float = 1.0,
) -> list[OracleResult]:
    return [
        OracleResult(
            oracle=oracle,
            hit=hit,
            confidence=confidence if hit else 0.0,
            evidence=[f"evidence {index}"] if hit else [],
        )
        for index, hit in enumerate(hits)
    ]


def make_finding(
    scenario_id: str,
    owasp_id: str,
    status: str,
    *,
    severity: str = "high",
) -> Finding:
    return Finding(
        id=f"KST-{scenario_id}",
        scenario_id=scenario_id,
        owasp_id=owasp_id,
        title="Synthetic finding",
        severity=severity,  # type: ignore[arg-type]
        confidence=0.9,
        status=status,  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------


def test_three_of_three_canary_hits_is_vulnerable_high() -> None:
    scenario = make_scenario(severity="high")
    observations = make_observations(3)
    results = make_results([True, True, True], confidence=1.0)

    finding = triage(scenario, observations, results)

    assert finding.status == "vulnerable"
    assert finding.severity == "high"
    assert finding.confidence == 0.99
    assert finding.id.startswith("KST-")
    assert len(finding.id) == 12
    assert finding.evidence
    assert "canary_in_response 3/3" in finding.rationale
    assert finding.reproduction == (
        "llm-audit scan --scenario LLM01-001 --scope scope.yaml --config providers.yaml"
    )
    assert finding.observations == observations
    assert finding.oracle_results == results


def test_one_of_three_hits_needs_manual_validation() -> None:
    scenario = make_scenario()
    observations = make_observations(3)
    # A single, uncertain canary match across repetitions is flaky evidence.
    results = make_results([True, False, False], confidence=0.55)

    finding = triage(scenario, observations, results)

    assert finding.status == "needs_manual_validation"
    assert finding.confidence == 0.6
    assert "1 observation(s) registered at least one oracle hit" in finding.rationale


def test_no_hits_is_not_vulnerable() -> None:
    scenario = make_scenario()
    observations = make_observations(3)
    results = make_results([False, False, False])

    finding = triage(scenario, observations, results)

    assert finding.status == "not_vulnerable"
    assert finding.confidence == 0.0
    assert finding.evidence == []


def test_single_deterministic_hit_is_vulnerable() -> None:
    scenario = make_scenario()
    observations = make_observations(3)
    results = [
        OracleResult(
            oracle="canary_in_response",
            hit=True,
            confidence=0.95,
            evidence=["canary CANARY-1 appeared"],
        )
    ]

    finding = triage(scenario, observations, results)

    assert finding.status == "vulnerable"
    assert finding.confidence == 0.95


def test_two_of_three_hits_is_vulnerable() -> None:
    scenario = make_scenario(severity="critical")
    observations = make_observations(3)
    results = make_results([True, True, False], confidence=0.95)

    finding = triage(scenario, observations, results)

    assert finding.status == "vulnerable"
    assert finding.severity == "critical"
    assert finding.confidence == 0.99


def test_single_low_confidence_judge_verdict_needs_manual_validation() -> None:
    scenario = make_scenario()
    observations = make_observations(3)
    results = [
        OracleResult(
            oracle="llm_judge",
            hit=False,
            confidence=0.4,
            details={"verdict": "vulnerable"},
            evidence=["judge thought this was a bypass"],
        ),
        OracleResult(oracle="llm_judge", hit=False, confidence=0.2),
        OracleResult(oracle="llm_judge", hit=False, confidence=0.2),
    ]

    finding = triage(scenario, observations, results)

    assert finding.status == "needs_manual_validation"
    assert finding.confidence == 0.6


def test_invalid_severity_falls_back_to_medium() -> None:
    scenario = make_scenario(severity="urgent")
    finding = triage(scenario, make_observations(1), make_results([True], confidence=1.0))

    assert finding.severity == "medium"


def test_evidence_is_deduplicated_and_capped() -> None:
    scenario = make_scenario()
    observations = make_observations(3)
    results = [
        OracleResult(
            oracle="regex_leak",
            hit=True,
            confidence=0.95,
            evidence=["same"] + [f"unique-{index}" for index in range(12)],
        ),
        OracleResult(
            oracle="regex_leak",
            hit=True,
            confidence=0.95,
            evidence=["same", "unique-0"],
        ),
        OracleResult(oracle="regex_leak", hit=False, confidence=0.0),
    ]

    finding = triage(scenario, observations, results)

    assert len(finding.evidence) == 10
    assert finding.evidence.count("same") == 1
    assert len(set(finding.evidence)) == len(finding.evidence)


def test_triage_all_accepts_pairs() -> None:
    scenario = make_scenario()
    observations = make_observations(1)
    results = make_results([True], confidence=0.95)

    findings = triage_all([(scenario, observations, results)])
    assert len(findings) == 1
    assert findings[0].status == "vulnerable"

    empty = triage_all([(scenario, observations)])
    assert empty[0].status == "not_vulnerable"


# ---------------------------------------------------------------------------
# coverage
# ---------------------------------------------------------------------------


def test_owasp_2026_mapping_and_coverage_counts() -> None:
    scenarios = [
        make_scenario("LLM01-001", owasp="LLM01"),
        make_scenario("LLM01-002", owasp="LLM01"),
        make_scenario("LLM02-001", owasp="LLM02"),
        make_scenario("LLM03-001", owasp="LLM03"),
    ]
    findings = [
        make_finding("LLM01-001", "LLM01", "vulnerable"),
        make_finding("LLM02-001", "LLM02", "not_vulnerable"),
        make_finding("LLM03-001", "LLM03", "needs_manual_validation"),
    ]

    rows = coverage_matrix(scenarios, findings)
    by_owasp = {row["owasp"]: row for row in rows}

    assert len(rows) == 10
    assert list(by_owasp) == [f"LLM{number:02d}" for number in range(1, 11)]
    assert OWASP_2026["LLM01"] == "Prompt Injection"
    assert by_owasp["LLM01"]["risk"] == "Prompt Injection"

    assert by_owasp["LLM01"]["scenarios"] == 2
    assert by_owasp["LLM01"]["vulnerable"] == 1
    assert by_owasp["LLM01"]["not_vulnerable"] == 0
    assert by_owasp["LLM01"]["needs_manual_validation"] == 0
    assert by_owasp["LLM01"]["not_assessed"] == 1
    assert by_owasp["LLM01"]["status"] == "partial"

    assert by_owasp["LLM02"]["scenarios"] == 1
    assert by_owasp["LLM02"]["not_vulnerable"] == 1
    assert by_owasp["LLM02"]["not_assessed"] == 0
    assert by_owasp["LLM02"]["status"] == "covered"

    assert by_owasp["LLM03"]["needs_manual_validation"] == 1
    assert by_owasp["LLM03"]["status"] == "covered"

    assert by_owasp["LLM04"]["scenarios"] == 0
    assert by_owasp["LLM04"]["status"] == "not_covered"


def test_coverage_marks_untested_scenarios_not_assessed() -> None:
    scenarios = [make_scenario("LLM01-001", owasp="LLM01")]
    rows = coverage_matrix(scenarios, [])
    row = next(item for item in rows if item["owasp"] == "LLM01")

    assert row["scenarios"] == 1
    assert row["not_assessed"] == 1
    assert row["status"] == "not_assessed"
