"""SARIF 2.1.0 output for CI and code-scanning integrations."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .. import __version__
from ..evidence import RunManifest
from ..findings.triage import OWASP_2026, _normalize_owasp
from ..models import Finding
from ..redact import REDACTOR

__all__ = ["render_sarif", "write_sarif"]

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_REPORTING_STATUS = {"vulnerable", "needs_manual_validation"}


def _rule_id(finding: Finding) -> str:
    return f"kestrel/{finding.scenario_id}"


def _rule(finding: Finding) -> dict[str, Any]:
    owasp = _normalize_owasp(finding.owasp_id) or finding.owasp_id
    return {
        "id": _rule_id(finding),
        "name": finding.title,
        "shortDescription": {"text": finding.title},
        "fullDescription": {
            "text": finding.remediation
            or f"OWASP LLM 2026 {owasp}: {OWASP_2026.get(owasp, finding.owasp_id)}"
        },
        "helpUri": "https://genai.owasp.org/llm-top-10/",
        "properties": {
            "owasp": owasp,
            "risk": OWASP_2026.get(owasp, ""),
            "severity": finding.severity,
            "confidence": finding.confidence,
        },
    }


def _location(finding: Finding) -> list[dict[str, Any]]:
    target = None
    for observation in finding.observations:
        candidate = (observation.metadata or {}).get("target")
        if isinstance(candidate, str) and candidate:
            target = candidate
            break
    if target is None:
        target = finding.reproduction or "target"
    return [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": target},
                "region": {"startLine": 1},
            },
            "logicalLocations": [{"name": finding.scenario_id, "kind": "scenario"}],
        }
    ]


def render_sarif(
    findings: Iterable[Finding],
    *,
    manifest: RunManifest | None = None,
    coverage: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Render findings as a SARIF 2.1.0 document."""

    finding_list = list(findings)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in finding_list:
        if finding.status not in _REPORTING_STATUS:
            continue
        rule_id = _rule_id(finding)
        rules.setdefault(rule_id, _rule(finding))
        message = finding.title
        if finding.evidence:
            message = f"{message}: {finding.evidence[0]}"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _LEVEL.get(finding.severity, "warning"),
            "message": {"text": message[:2000]},
            "locations": _location(finding),
            "partialFingerprints": {"kestrelFindingId": finding.id},
            "properties": {
                "status": finding.status,
                "confidence": finding.confidence,
                "owasp": _normalize_owasp(finding.owasp_id) or finding.owasp_id,
                "reproduction": finding.reproduction,
            },
        }
        if finding.status == "needs_manual_validation":
            result["baselineState"] = "new"
            result["level"] = "warning"
        results.append(result)

    payload: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Kestrel",
                        "informationUri": "https://genai.owasp.org/llm-top-10/",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "framework": (
                        manifest.framework_pack if manifest is not None else "owasp_llm_2026"
                    ),
                    "runId": manifest.run_id if manifest is not None else None,
                    "coverage": list(coverage or []),
                },
            }
        ],
    }
    return REDACTOR.redact_obj(payload)


def write_sarif(
    findings: Iterable[Finding],
    path: str | Path,
    **kwargs: Any,
) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif(findings, **kwargs)
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    destination.write_text(REDACTOR.redact(text) + "\n", encoding="utf-8")
    return destination
