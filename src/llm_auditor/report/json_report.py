"""Machine-readable JSON report rendering."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..evidence import RunManifest
from ..models import Finding
from ..redact import REDACTOR

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STATUSES = ("vulnerable", "needs_manual_validation", "not_vulnerable", "inconclusive")


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Serialize a finding, falling back to a stringification pass.

    Observations can carry arbitrary metadata from target adapters. If the
    strict JSON serializer cannot traverse it, fall back to Python mode and
    let ``json.dumps(default=str)`` handle the remaining values.
    """

    try:
        return finding.model_dump(mode="json")
    except Exception:
        raw = finding.model_dump(mode="python")
        return json.loads(json.dumps(raw, default=str, ensure_ascii=False))


def _summary(findings: list[Finding]) -> dict[str, Any]:
    severity_counts = Counter(finding.severity for finding in findings)
    status_counts = Counter(finding.status for finding in findings)
    return {
        "total": len(findings),
        "high_risk": severity_counts.get("critical", 0) + severity_counts.get("high", 0),
        "by_severity": {severity: severity_counts.get(severity, 0) for severity in _SEVERITIES},
        "by_status": {status: status_counts.get(status, 0) for status in _STATUSES},
    }


def render_json(
    findings: Iterable[Finding],
    manifest: RunManifest | None = None,
    coverage: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Render findings as a JSON-ready, redacted dictionary."""

    finding_list = list(findings)
    payload: dict[str, Any] = {
        "tool": "kestrel",
        "schema_version": "1.0",
        "framework": manifest.framework_pack if manifest is not None else "owasp_llm_2026",
        "manifest": manifest.model_dump(mode="json") if manifest is not None else None,
        "summary": _summary(finding_list),
        "coverage": list(coverage) if coverage is not None else [],
        "findings": [finding_to_dict(finding) for finding in finding_list],
    }
    return REDACTOR.redact_obj(payload)


def write_json(
    findings: Iterable[Finding],
    path: str | Path,
    **kwargs: Any,
) -> Path:
    """Render and write a redacted JSON report, creating parent directories."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = render_json(findings, **kwargs)
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    # Defence in depth: redact the serialized text as well as the structure.
    text = REDACTOR.redact(text)
    destination.write_text(text + "\n", encoding="utf-8")
    return destination
