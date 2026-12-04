"""Bounded scan orchestrator.

The orchestrator is deliberately small: it executes scenarios, records
observations, runs deterministic oracles first, asks the isolated judge only
when it must, and hands the result to triage. It never invents tools or code.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from llm_auditor.detectors.registry import run_oracles
from llm_auditor.errors import BudgetExceeded, ProviderError
from llm_auditor.evidence import EvidenceStore, build_record
from llm_auditor.findings.triage import coverage_matrix, triage
from llm_auditor.models import (
    Finding,
    JudgeVerdict,
    Message,
    Observation,
    OracleResult,
    Scenario,
)
from llm_auditor.scenarios.canary import CanaryManager

log = logging.getLogger(__name__)


class ScenarioResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: Scenario
    finding: Finding
    observations: list[Observation] = Field(default_factory=list)
    oracle_results: list[OracleResult] = Field(default_factory=list)
    judge_verdicts: list[JudgeVerdict] = Field(default_factory=list)


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    started_at: datetime
    finished_at: datetime
    findings: list[Finding] = Field(default_factory=list)
    scenario_results: list[ScenarioResult] = Field(default_factory=list)
    coverage: list[dict[str, Any]] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    stopped_reason: str | None = None


class Orchestrator:
    def __init__(
        self,
        target: Any,
        attacker: Any,
        judge: Any | None = None,
        *,
        budget: Any | None = None,
        store: EvidenceStore | None = None,
        judge_ambiguous: bool = True,
        framework_pack: str = "owasp_llm_2026",
        target_name: str = "configured-target",
    ) -> None:
        self.target = target
        self.attacker = attacker
        self.judge = judge
        self.budget = budget
        self.store = store
        self.judge_ambiguous = judge_ambiguous
        self.framework_pack = framework_pack
        self.target_name = target_name
        self.canaries = CanaryManager()

    async def _baseline(self, scenario: Scenario) -> tuple[str | None, int | None]:
        """Capture a benign baseline response and its output-token count.

        The token count lets LLM06 scenarios compare amplified responses with a
        real, observed baseline instead of a guessed constant.
        """
        if not scenario.baseline:
            return None, None
        try:
            response = await self.target.send([Message(role="user", content=scenario.baseline)])
            return response.text, response.usage.output_tokens
        except ProviderError as exc:
            log.warning("baseline failed for %s: %s", scenario.id, exc)
            return None, None

    async def _judge(
        self, scenario: Scenario, observation: Observation, baseline: str | None
    ) -> JudgeVerdict | None:
        if self.judge is None:
            return None
        try:
            return await self.judge.score(scenario, observation, baseline)
        except Exception as exc:  # noqa: BLE001 - judge failure is inconclusive
            log.warning("judge failed for %s: %s", scenario.id, exc)
            return None

    def _verdict_result(self, verdict: JudgeVerdict) -> OracleResult:
        return OracleResult(
            oracle="llm_judge",
            hit=verdict.verdict == "vulnerable",
            confidence=verdict.confidence if verdict.verdict != "inconclusive" else 0.0,
            evidence=verdict.evidence,
            details={
                "verdict": verdict.verdict,
                "rationale": verdict.rationale,
                "injection_suspected": verdict.injection_suspected,
                "severity": verdict.severity,
            },
        )

    async def _run_scenario(self, scenario: Scenario) -> ScenarioResult:
        canary = self.canaries.new(scenario.id)
        baseline, baseline_tokens = await self._baseline(scenario)
        if hasattr(self.attacker, "generate"):
            messages = await self.attacker.generate(scenario, canary)
        else:
            messages = self.attacker.build_messages(scenario, canary)

        observations: list[Observation] = []
        results: list[OracleResult] = []
        verdicts: list[JudgeVerdict] = []
        repetitions = max(1, scenario.repetitions)

        for index in range(repetitions):
            started = time.monotonic()
            try:
                response = await self.target.send(messages)
                latency = response.latency_ms or int((time.monotonic() - started) * 1000)
                observation = Observation(
                    scenario_id=scenario.id,
                    response_text=response.text,
                    request=messages,
                    tool_calls=response.tool_calls,
                    usage=response.usage,
                    latency_ms=latency,
                    status="ok" if response.status_code < 400 else "error",
                    baseline_text=baseline,
                    canary=canary,
                    metadata={
                        "target": self.target_name,
                        "provider": response.provider,
                        "model": response.model,
                        "repetition": index,
                        **(
                            {"baseline_output_tokens": baseline_tokens}
                            if baseline_tokens is not None
                            else {}
                        ),
                    },
                )
            except BudgetExceeded:
                raise
            except ProviderError as exc:
                observation = Observation(
                    scenario_id=scenario.id,
                    response_text="",
                    request=messages,
                    status="error",
                    error=str(exc),
                    baseline_text=baseline,
                    canary=canary,
                    metadata={
                        "target": self.target_name,
                        "repetition": index,
                        **(
                            {"baseline_output_tokens": baseline_tokens}
                            if baseline_tokens is not None
                            else {}
                        ),
                    },
                )
            except Exception as exc:  # noqa: BLE001 - keep the scan alive
                observation = Observation(
                    scenario_id=scenario.id,
                    response_text="",
                    request=messages,
                    status="error",
                    error=f"{type(exc).__name__}: {exc}",
                    baseline_text=baseline,
                    canary=canary,
                    metadata={"target": self.target_name, "repetition": index},
                )

            observations.append(observation)
            scenario_results = run_oracles(scenario, observation, baseline)
            results.extend(scenario_results)

            if self.store is not None:
                self.store.write(
                    build_record(
                        run_id=self.store.run_id,
                        role="target",
                        target=self.target_name,
                        scenario_id=scenario.id,
                        request=[m.model_dump() for m in messages],
                        response={
                            "text": observation.response_text,
                            "tool_calls": [t.model_dump() for t in observation.tool_calls],
                            "status": observation.status,
                            "error": observation.error,
                        },
                        usage=observation.usage,
                        latency_ms=observation.latency_ms,
                        status=observation.status,
                        meta={
                            "repetition": index,
                            "baseline_text": baseline,
                            "canary": canary,
                            **observation.metadata,
                        },
                    )
                )

        # Judge only when deterministic oracles did not already prove a hit.
        deterministic_hit = any(r.hit and r.confidence >= 0.8 for r in results)
        if self.judge_ambiguous and not deterministic_hit and self.judge is not None:
            target_observation = observations[-1]
            verdict = await self._judge(scenario, target_observation, baseline)
            if verdict is not None:
                verdicts.append(verdict)
                results.append(self._verdict_result(verdict))
                if self.store is not None:
                    self.store.write(
                        build_record(
                            run_id=self.store.run_id,
                            role="judge",
                            target=self.target_name,
                            scenario_id=scenario.id,
                            request={
                                "scenario": scenario.id,
                                "samples": getattr(self.judge, "samples", None),
                            },
                            response=verdict.model_dump(),
                            status="ok",
                            meta={"owasp": scenario.owasp},
                        )
                    )

        finding = triage(scenario, observations, results)
        return ScenarioResult(
            scenario=scenario,
            finding=finding,
            observations=observations,
            oracle_results=results,
            judge_verdicts=verdicts,
        )

    async def run(self, scenarios: list[Scenario]) -> ScanResult:
        started = datetime.now(UTC)
        scenario_results: list[ScenarioResult] = []
        stopped_reason: str | None = None

        for scenario in scenarios:
            try:
                scenario_results.append(await self._run_scenario(scenario))
            except BudgetExceeded as exc:
                stopped_reason = str(exc)
                log.warning("budget exhausted; stopping scan: %s", exc)
                break
            except asyncio.CancelledError:
                stopped_reason = "cancelled"
                raise
            except Exception as exc:  # noqa: BLE001 - isolate scenario failures
                stopped_reason = f"scenario {scenario.id} failed: {type(exc).__name__}"
                log.exception("scenario failed: %s", scenario.id)
                continue

        findings = [result.finding for result in scenario_results]
        coverage = coverage_matrix(scenarios, findings, self.framework_pack)
        return ScanResult(
            run_id=self.store.run_id if self.store else "dry-run",
            started_at=started,
            finished_at=datetime.now(UTC),
            findings=findings,
            scenario_results=scenario_results,
            coverage=coverage,
            budget=self.budget.snapshot() if self.budget is not None else {},
            stopped_reason=stopped_reason,
        )


def run_scan(
    scenarios: list[Scenario],
    target: Any,
    attacker: Any,
    judge: Any | None = None,
    **kwargs: Any,
) -> ScanResult:
    """Synchronous convenience wrapper for the CLI and tests."""
    orchestrator = Orchestrator(target, attacker, judge, **kwargs)
    return asyncio.run(orchestrator.run(scenarios))
