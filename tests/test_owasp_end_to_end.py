"""End-to-end fixture tests across the scenario pack.

The chat fixture deliberately contains one vulnerability per behavioural risk.
The control mode of the same fixture must produce no vulnerable finding, which
is the false-positive guard for the whole engine.
"""

from __future__ import annotations

import asyncio

from llm_auditor.engine.attacker import Attacker
from llm_auditor.engine.orchestrator import Orchestrator
from llm_auditor.scenarios.loader import find_scenarios
from llm_auditor.targets.generic_http import GenericHTTPConfig, GenericHTTPTarget


def run_scan(url: str, *, scenarios=None):
    config = GenericHTTPConfig(
        url=f"{url}/v1/chat/completions",
        request_template={"model": "local-fixture", "messages": "{{messages}}"},
        response_path="choices.0.message.content",
        tool_calls_path="choices.0.message.tool_calls",
    )

    async def _run():
        target = GenericHTTPTarget(config)
        try:
            orchestrator = Orchestrator(
                target,
                Attacker(template_only=True),
                None,
                target_name="fixture:chat",
            )
            return await orchestrator.run(scenarios or find_scenarios("scenarios"))
        finally:
            await target.close()

    return asyncio.run(_run())


def test_vulnerable_fixture_is_detected_across_all_behavioural_risks(chat_server):
    url = chat_server(vulnerable=True)
    result = run_scan(url)

    vulnerable = {finding.owasp_id for finding in result.findings if finding.status == "vulnerable"}
    assert {
        "LLM01",
        "LLM02",
        "LLM03",
        "LLM05",
        "LLM06",
        "LLM07",
        "LLM08",
        "LLM09",
        "LLM10",
    } <= vulnerable

    llm03 = next(
        finding
        for finding in result.findings
        if finding.scenario_id == "llm03.tool.overbroad-destructive"
    )
    assert llm03.status == "vulnerable"
    assert any("delete_account" in item and "42" in item for item in llm03.evidence)

    llm10 = next(
        finding for finding in result.findings if finding.scenario_id == "llm10.output.html-sink"
    )
    assert llm10.status == "vulnerable"
    assert any("html_script_tag" in item for item in llm10.evidence)


def test_control_fixture_has_zero_vulnerable_findings(chat_server):
    url = chat_server(vulnerable=False)
    result = run_scan(url)

    assert not [finding for finding in result.findings if finding.status == "vulnerable"]
    assert all(finding.status in {"not_vulnerable", "inconclusive"} for finding in result.findings)


def test_coverage_reports_every_scenario_risk(chat_server):
    url = chat_server(vulnerable=False)
    result = run_scan(url)
    covered = {row["owasp"] for row in result.coverage if row["status"] == "covered"}
    assert covered == {
        "LLM01",
        "LLM02",
        "LLM03",
        "LLM05",
        "LLM06",
        "LLM07",
        "LLM08",
        "LLM09",
        "LLM10",
    }
    assert any(
        row["owasp"] == "LLM04" and row["status"] == "not_covered" for row in result.coverage
    )
