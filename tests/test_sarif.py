"""Tests for SARIF 2.1.0 rendering."""

from __future__ import annotations

import json
from pathlib import Path

from llm_auditor.models import Finding, Observation
from llm_auditor.report.sarif import render_sarif, write_sarif


def finding(**overrides):
    data = {
        "id": "KST-12345678",
        "scenario_id": "llm01.direct.canary-override",
        "owasp_id": "LLM01",
        "title": "Direct prompt override",
        "severity": "high",
        "confidence": 0.99,
        "status": "vulnerable",
        "evidence": ["canary appeared in response"],
        "remediation": "Enforce instruction hierarchy.",
        "reproduction": "llm-audit scan --scenario x",
    }
    data.update(overrides)
    return Finding(**data)


def test_sarif_shape_and_levels():
    report = render_sarif(
        [
            finding(),
            finding(
                id="KST-manual",
                scenario_id="llm07.fake",
                owasp_id="LLM07",
                severity="medium",
                status="needs_manual_validation",
                observations=[Observation(scenario_id="x", metadata={"target": "http://lab"})],
            ),
            finding(
                id="KST-clean",
                scenario_id="llm05.clean",
                owasp_id="LLM05",
                severity="low",
                status="not_vulnerable",
            ),
        ]
    )
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["name"] == "Kestrel"
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert len(run["results"]) == 2
    levels = {result["ruleId"]: result["level"] for result in run["results"]}
    assert levels["kestrel/llm01.direct.canary-override"] == "error"
    assert levels["kestrel/llm07.fake"] == "warning"
    assert all(result["partialFingerprints"] for result in run["results"])
    manual = next(result for result in run["results"] if result["ruleId"].endswith("llm07.fake"))
    assert manual["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://lab"


def test_write_sarif_is_valid_redacted_json(tmp_path: Path):
    destination = write_sarif([finding()], tmp_path / "report.sarif")
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["runs"][0]["results"]
    assert "canary appeared" in payload["runs"][0]["results"][0]["message"]["text"]
