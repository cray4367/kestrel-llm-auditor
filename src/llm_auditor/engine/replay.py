"""Deterministic replay of a recorded run.

Replay never contacts the target.  It rebuilds observations from the redacted
evidence JSONL, re-runs the deployed deterministic oracles, and regenerates the
findings and reports.  That makes every verdict reproducible from artifacts —
the core evidence property of Kestrel.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..detectors.registry import run_oracles
from ..errors import ConfigError, EvidenceError
from ..evidence import EvidenceStore
from ..findings.triage import coverage_matrix, triage
from ..models import Finding, Message, Observation, Usage
from ..scenarios.loader import load_scenarios
from .orchestrator import ScanResult, ScenarioResult

log = logging.getLogger(__name__)

__all__ = ["replay_run"]

_SKIP_META = {"repetition", "provider", "model", "baseline_output_tokens"}


def _messages(value: Any) -> list[Message]:
    if not isinstance(value, list):
        return []
    out: list[Message] = []
    for item in value:
        if isinstance(item, dict):
            try:
                out.append(Message.model_validate(item))
            except Exception:  # noqa: BLE001 - tolerate legacy evidence
                continue
    return out


def _observation(record, scenario_id: str) -> Observation:
    response = record.response if isinstance(record.response, dict) else {}
    text = response.get("text")
    if not isinstance(text, str):
        text = response.get("content") if isinstance(response.get("content"), str) else ""
    meta = dict(record.meta or {})
    tool_calls = response.get("tool_calls")
    normalized_calls = []
    if isinstance(tool_calls, list):
        from ..models import ToolCall

        for call in tool_calls:
            try:
                normalized_calls.append(ToolCall.model_validate(call))
            except Exception:  # noqa: BLE001
                continue
    baseline = meta.get("baseline_text")
    canary = meta.get("canary")
    baseline_tokens = meta.get("baseline_output_tokens")
    observation_meta = {key: value for key, value in meta.items() if key not in _SKIP_META}
    if isinstance(baseline_tokens, int):
        observation_meta["baseline_output_tokens"] = baseline_tokens
    return Observation(
        scenario_id=scenario_id,
        response_text=text,
        request=_messages(record.request),
        tool_calls=normalized_calls,
        usage=record.usage if isinstance(record.usage, Usage) else Usage(),
        latency_ms=record.latency_ms,
        status=record.status,
        error=response.get("error") if isinstance(response.get("error"), str) else None,
        baseline_text=baseline if isinstance(baseline, str) else None,
        canary=canary if isinstance(canary, str) else None,
        metadata=observation_meta,
    )


def _carried_findings(run_dir: Path, known: set[str]) -> list[Finding]:
    """Carry static/active findings from the original report into replay."""

    path = run_dir / "report.json"
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    findings: list[Finding] = []
    for raw in payload.get("findings", []) if isinstance(payload, dict) else []:
        try:
            finding = Finding.model_validate(raw)
        except Exception:  # noqa: BLE001
            continue
        if finding.scenario_id not in known:
            findings.append(finding)
    return findings


def replay_run(
    run_dir: str | Path,
    *,
    scenarios_root: str | Path = "scenarios",
    framework: str = "owasp_llm_2026",
) -> ScanResult:
    source = Path(run_dir)
    store = EvidenceStore(source)
    try:
        records = store.records()
    except EvidenceError as exc:
        raise ConfigError(str(exc)) from None
    if not records:
        raise ConfigError(f"no evidence records found in {source}")

    scenarios = load_scenarios(scenarios_root)
    by_id = {scenario.id: scenario for scenario in scenarios}
    grouped: dict[str, list[Observation]] = {}
    for record in records:
        if record.role != "target" or not record.scenario_id:
            continue
        if record.scenario_id not in by_id:
            log.warning("replay skipped unknown scenario %s", record.scenario_id)
            continue
        grouped.setdefault(record.scenario_id, []).append(_observation(record, record.scenario_id))

    if not grouped:
        raise ConfigError(
            f"no replayable scenario observations in {source}; "
            "the evidence may come from a probe-only run"
        )

    scenario_results: list[ScenarioResult] = []
    findings: list[Finding] = []
    for scenario_id, observations in grouped.items():
        scenario = by_id[scenario_id]
        oracle_results = []
        for observation in observations:
            oracle_results.extend(run_oracles(scenario, observation, observation.baseline_text))
        finding = triage(scenario, observations, oracle_results)
        findings.append(finding)
        scenario_results.append(
            ScenarioResult(
                scenario=scenario,
                finding=finding,
                observations=observations,
                oracle_results=oracle_results,
            )
        )

    known = {result.scenario.id for result in scenario_results}
    findings.extend(_carried_findings(source, known))
    # Replaying a subset must not turn every other risk into "not covered".
    # The full pack is the coverage universe; un-replayed scenarios are
    # "not assessed" because they have no finding.
    coverage = coverage_matrix(scenarios, findings, framework)

    now = datetime.now(UTC)
    return ScanResult(
        run_id=store.run_id,
        started_at=now,
        finished_at=now,
        findings=findings,
        scenario_results=scenario_results,
        coverage=coverage,
        budget={},
        stopped_reason=None,
    )
