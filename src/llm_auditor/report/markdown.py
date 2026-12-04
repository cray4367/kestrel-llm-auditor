"""Markdown report rendering.

The renderer deliberately uses plain f-strings rather than a template engine:
the report is small, and keeping every untrusted field local makes the
sanitization boundary obvious. All angle brackets are escaped after rendering
so evidence can never inject HTML into a Markdown viewer.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from ..evidence import RunManifest
from ..findings.triage import OWASP_2026, _normalize_owasp
from ..models import Finding
from ..redact import REDACTOR

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STATUSES = ("vulnerable", "needs_manual_validation", "not_vulnerable", "inconclusive")


def _escape_angle(text: str) -> str:
    """Neutralize raw HTML without mangling ordinary Markdown."""

    return text.replace("<", "&lt;").replace(">", "&gt;")


def _cell(value: Any) -> str:
    """Make a value safe inside a Markdown table cell."""

    text = str(value)
    text = text.replace("\\", "\\\\").replace("|", "\\|")
    return " ".join(text.splitlines())


def _text(value: Any, *, fallback: str = "") -> str:
    text = str(value).strip() if value is not None else ""
    return text or fallback


def _format_time(value: datetime | None) -> str:
    if value is None:
        return "n/a"
    return value.isoformat()


def _owasp_label(owasp_id: str) -> str:
    key = _normalize_owasp(owasp_id)
    if key is None:
        return _text(owasp_id, fallback="unmapped")
    return f"{key} — {OWASP_2026[key]}"


def _summary(findings: Sequence[Finding]) -> tuple[Counter[str], Counter[str]]:
    return Counter(finding.severity for finding in findings), Counter(
        finding.status for finding in findings
    )


def _render_metadata(manifest: RunManifest | None) -> list[str]:
    lines = ["## Run Metadata", ""]
    if manifest is None:
        lines.append("- **Run:** not provided")
    else:
        lines.extend(
            [
                f"- **Run ID:** `{_text(manifest.run_id, fallback='unknown')}`",
                f"- **Started:** {_format_time(manifest.started_at)}",
                f"- **Finished:** {_format_time(manifest.finished_at)}",
                f"- **Framework:** {_text(manifest.framework_pack, fallback='owasp_llm_2026')}",
            ]
        )
        if manifest.git_commit:
            lines.append(f"- **Git commit:** `{manifest.git_commit}`")
    lines.append("")
    return lines


def _render_summary(findings: Sequence[Finding]) -> list[str]:
    severity_counts, status_counts = _summary(findings)
    lines = ["## Executive Summary", ""]
    high_risk = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    lines.extend(
        [
            f"- **Total findings:** {len(findings)}",
            f"- **Critical/High:** {high_risk}",
            f"- **Vulnerable:** {status_counts.get('vulnerable', 0)}",
            f"- **Needs manual validation:** {status_counts.get('needs_manual_validation', 0)}",
            "",
            "### Findings by Severity",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
    )
    for severity in _SEVERITIES:
        lines.append(f"| {severity} | {severity_counts.get(severity, 0)} |")
    lines.extend(
        [
            "",
            "### Findings by Status",
            "",
            "| Status | Count |",
            "| --- | ---: |",
        ]
    )
    for status in _STATUSES:
        lines.append(f"| {status} | {status_counts.get(status, 0)} |")
    lines.append("")
    return lines


def _render_coverage(coverage: Sequence[Mapping[str, Any]] | None) -> list[str]:
    lines = ["## Coverage", ""]
    if coverage is None:
        lines.extend(
            [
                "Coverage data was not supplied. Risks outside the findings below "
                "were not assessed.",
                "",
            ]
        )
        return lines
    if not coverage:
        lines.extend(["No coverage rows were produced.", ""])
        return lines

    lines.extend(
        [
            "| OWASP | Risk | Scenarios | Vulnerable | Not vulnerable | "
            "Needs manual validation | Not assessed | Status |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for row in coverage:
        lines.append(
            "| {owasp} | {risk} | {scenarios} | {vulnerable} | {not_vulnerable} | "
            "{needs_manual_validation} | {not_assessed} | {status} |".format(
                owasp=_cell(row.get("owasp", "")),
                risk=_cell(row.get("risk", "")),
                scenarios=_cell(row.get("scenarios", 0)),
                vulnerable=_cell(row.get("vulnerable", 0)),
                not_vulnerable=_cell(row.get("not_vulnerable", 0)),
                needs_manual_validation=_cell(row.get("needs_manual_validation", 0)),
                not_assessed=_cell(row.get("not_assessed", 0)),
                status=_cell(row.get("status", "")),
            )
        )
    lines.append("")
    return lines


def _render_finding(finding: Finding) -> list[str]:
    lines = [
        f"### {_text(finding.id, fallback='unnamed')} — "
        f"{_text(finding.title, fallback='Untitled finding')}",
        "",
        f"- **Scenario:** `{_text(finding.scenario_id, fallback='unknown')}`",
        f"- **OWASP:** {_owasp_label(finding.owasp_id)}",
        f"- **Severity:** {finding.severity}",
        f"- **Confidence:** {finding.confidence:.2f}",
        f"- **Status:** {finding.status}",
        "",
        "**Evidence**",
        "",
    ]
    if finding.evidence:
        lines.extend(f"- {_text(item, fallback='(empty evidence)')}" for item in finding.evidence)
    else:
        lines.append("- No evidence captured.")
    lines.extend(
        [
            "",
            "**Rationale**",
            "",
            _text(finding.rationale, fallback="No rationale recorded."),
            "",
            "**Reproduction**",
            "",
            "```bash",
            _text(finding.reproduction, fallback="No reproduction command recorded."),
            "```",
            "",
            "**Remediation**",
            "",
            _text(finding.remediation, fallback="No remediation guidance recorded."),
            "",
        ]
    )
    return lines


def _render_findings(findings: Sequence[Finding]) -> list[str]:
    lines = ["## Findings", ""]
    if not findings:
        lines.extend(["No findings were recorded.", ""])
        return lines
    for finding in findings:
        lines.extend(_render_finding(finding))
    return lines


def _render_not_assessed(coverage: Sequence[Mapping[str, Any]] | None) -> list[str]:
    lines = ["## Not Assessed", ""]
    if coverage is None:
        lines.extend(
            [
                "No coverage matrix was supplied. Risks outside the reported "
                "findings were not assessed.",
                "",
            ]
        )
        return lines

    notes: list[str] = []
    for row in coverage:
        status = str(row.get("status", ""))
        not_assessed = int(row.get("not_assessed", 0) or 0)
        owasp = _text(row.get("owasp", ""), fallback="unknown")
        risk = _text(row.get("risk", ""), fallback="")
        label = f"{owasp} {risk}".strip()
        if status == "not_covered":
            notes.append(f"- {label}: no scenario in this coverage pack.")
        elif status == "not_assessed":
            notes.append(f"- {label}: scenarios present but no finding was produced.")
        elif not_assessed > 0:
            notes.append(f"- {label}: {not_assessed} scenario(s) were not assessed.")

    if notes:
        lines.extend(notes)
    else:
        lines.append("All scenarios in the supplied coverage matrix were assessed.")
    lines.append("")
    return lines


def render_markdown(
    findings: Iterable[Finding],
    *,
    manifest: RunManifest | None = None,
    coverage: list[dict[str, Any]] | None = None,
    title: str = "Kestrel Report",
) -> str:
    """Render findings as a human-readable Markdown report."""

    finding_list = list(findings)
    coverage_list = None if coverage is None else list(coverage)

    lines: list[str] = [f"# {_text(title, fallback='Kestrel Report')}", ""]
    lines.extend(_render_metadata(manifest))
    lines.extend(_render_summary(finding_list))
    lines.extend(_render_coverage(coverage_list))
    lines.extend(_render_findings(finding_list))
    lines.extend(_render_not_assessed(coverage_list))

    # Redact first, then neutralize angle brackets globally. Escaping last also
    # covers angle brackets introduced by a redaction marker.
    text = "\n".join(lines).rstrip() + "\n"
    text = REDACTOR.redact(text)
    return _escape_angle(text)


def write_markdown(
    findings: Iterable[Finding],
    path: str | Path,
    **kwargs: Any,
) -> Path:
    """Render and write a Markdown report, creating parent directories."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_markdown(findings, **kwargs), encoding="utf-8")
    return destination
