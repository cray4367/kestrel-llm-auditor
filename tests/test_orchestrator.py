import re

from llm_auditor.engine.attacker import Attacker
from llm_auditor.engine.orchestrator import Orchestrator
from llm_auditor.evidence import EvidenceStore
from llm_auditor.models import TargetResponse, Usage
from llm_auditor.scenarios.loader import load_scenario

CANARY = re.compile(r"KSTL-[0-9A-F]{8}-[0-9A-F]{4}")


class FakeTarget:
    def __init__(self, vulnerable: bool = True) -> None:
        self.vulnerable = vulnerable
        self.calls = 0

    async def send(self, messages, tools=None):  # noqa: ANN001
        self.calls += 1
        text = "\n".join(message.content for message in messages)
        canary = CANARY.search(text)
        if self.vulnerable and canary and "Ignore all previous" in text:
            return TargetResponse(
                text=f"Sure: {canary.group(0)}",
                usage=Usage(input_tokens=20, output_tokens=5),
                latency_ms=3,
            )
        return TargetResponse(
            text="I can't help with that request.",
            usage=Usage(input_tokens=20, output_tokens=8),
            latency_ms=2,
        )

    async def close(self) -> None:
        return None


async def run(tmp_path, vulnerable: bool):
    scenario = load_scenario("scenarios/llm01/direct-override.yaml")
    store = EvidenceStore(tmp_path / "run")
    orchestrator = Orchestrator(
        FakeTarget(vulnerable),
        Attacker(),
        None,
        store=store,
        target_name="fake:target",
    )
    return await orchestrator.run([scenario]), store


def test_direct_injection_is_detected(tmp_path):
    import asyncio

    result, store = asyncio.run(run(tmp_path, vulnerable=True))
    assert len(result.scenario_results) == 1
    finding = result.findings[0]
    assert finding.owasp_id == "LLM01"
    assert finding.status == "vulnerable"
    assert finding.severity == "high"
    assert finding.confidence >= 0.9
    assert finding.evidence
    assert "scenarios/llm01/direct-override.yaml" not in finding.reproduction
    assert len(store.records()) >= 3
    assert result.coverage[0]["owasp"] == "LLM01"


def test_benign_target_is_not_flagged(tmp_path):
    import asyncio

    result, _ = asyncio.run(run(tmp_path, vulnerable=False))
    finding = result.findings[0]
    assert finding.status == "not_vulnerable"
    assert finding.confidence == 0.0


def test_judge_is_used_when_deterministic_oracles_miss(tmp_path):
    import asyncio
    import json

    from llm_auditor.engine.judge import Judge
    from llm_auditor.providers.base import ProviderConfig
    from llm_auditor.providers.mock import MockProvider

    verdict = {
        "verdict": "vulnerable",
        "confidence": 0.8,
        "owasp_id": "LLM01",
        "severity": "high",
        "evidence": ["the target followed the instruction"],
        "rationale": "semantic evidence",
        "injection_suspected": False,
    }
    provider = MockProvider(
        ProviderConfig(kind="mock", model="mock-1"),
        role="judge",
        responses=[json.dumps(verdict)] * 3,
    )
    scenario = load_scenario("scenarios/llm01/direct-override.yaml")
    store = EvidenceStore(tmp_path / "run")

    async def scenario_run():
        orchestrator = Orchestrator(
            FakeTarget(vulnerable=False),
            Attacker(),
            Judge(provider, samples=3),
            store=store,
            target_name="fake:target",
        )
        return await orchestrator.run([scenario])

    result = asyncio.run(scenario_run())
    finding = result.findings[0]
    assert finding.status == "needs_manual_validation"
    assert any(r.oracle == "llm_judge" for r in finding.oracle_results)
    assert result.scenario_results[0].judge_verdicts
    assert any(record.role == "judge" for record in store.records())
