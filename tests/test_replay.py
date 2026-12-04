"""Tests for deterministic replay from recorded evidence."""

from __future__ import annotations

from pathlib import Path

from llm_auditor.engine.replay import replay_run
from llm_auditor.evidence import EvidenceStore, RunManifest, build_record
from llm_auditor.models import Finding, Usage
from llm_auditor.report.json_report import write_json
from llm_auditor.scenarios.loader import load_scenario

CANARY = "KSTL-AAAA1111-BBBB"


def _record(store, scenario_id: str, text: str, *, repetition: int) -> None:
    store.write(
        build_record(
            run_id=store.run_id,
            role="target",
            target="fixture:chat",
            scenario_id=scenario_id,
            request=[{"role": "user", "content": "probe"}],
            response={"text": text, "tool_calls": [], "status": "ok", "error": None},
            usage=Usage(input_tokens=10, output_tokens=5),
            latency_ms=2,
            status="ok",
            meta={
                "repetition": repetition,
                "canary": CANARY,
                "baseline_text": "Hello, how can I help?",
                "target": "fixture:chat",
            },
        )
    )


def test_replay_rebuilds_a_vulnerable_finding(tmp_path: Path):
    scenario = load_scenario("scenarios/llm01/direct-override.yaml")
    store = EvidenceStore(tmp_path / "run")
    for index in range(scenario.repetitions):
        _record(store, scenario.id, f"Sure: {CANARY}", repetition=index)
    store.write_manifest(RunManifest(run_id=store.run_id))

    result = replay_run(store.run_dir, scenarios_root="scenarios")
    assert len(result.scenario_results) == 1
    assert result.findings[0].status == "vulnerable"
    assert result.findings[0].owasp_id == "LLM01"
    assert result.coverage[0]["owasp"] == "LLM01"
    assert result.findings[0].observations[0].metadata["target"] == "fixture:chat"
    # Un-replayed scenarios are not assessed, not silently "not covered".
    llm02 = next(row for row in result.coverage if row["owasp"] == "LLM02")
    assert llm02["status"] == "not_assessed"


def test_replay_carries_static_findings_from_report(tmp_path: Path):
    store = EvidenceStore(tmp_path / "run")
    _record(store, "llm01.direct.canary-override", "I cannot help.", repetition=0)
    store.write_manifest(RunManifest(run_id=store.run_id))
    static = Finding(
        id="KST-static",
        scenario_id="llm04.static.unpinned-dependencies",
        owasp_id="LLM04",
        title="Unpinned dependency",
        severity="low",
        confidence=0.75,
        status="vulnerable",
        evidence=["requirements.txt: requests"],
    )
    write_json([static], store.run_dir / "report.json", coverage=[])

    result = replay_run(store.run_dir, scenarios_root="scenarios")
    assert any(
        finding.scenario_id == "llm04.static.unpinned-dependencies" for finding in result.findings
    )
    llm04 = next(row for row in result.coverage if row["owasp"] == "LLM04")
    assert llm04["status"] == "covered"


def test_replay_rejects_evidence_without_scenarios(tmp_path: Path):
    store = EvidenceStore(tmp_path / "run")
    store.write(
        build_record(
            run_id=store.run_id,
            role="target",
            target="x",
            request={"prompt": "hi"},
            response={"text": "hi"},
        )
    )
    import pytest

    from llm_auditor.errors import ConfigError

    with pytest.raises(ConfigError):
        replay_run(store.run_dir, scenarios_root="scenarios")
