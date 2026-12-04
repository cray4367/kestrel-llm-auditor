"""Detector registry and oracle orchestration.

Scenario YAML refers to oracles by ``type``; this module resolves those names
to stateless detector instances, expands runtime templates (``{{canary}}``),
and aggregates per-oracle results into a single finding signal.
"""

from __future__ import annotations

from typing import Any

from ..models import Observation, OracleResult, Scenario
from .base import Detector
from .canary import CanaryDetector
from .output import CitationDetector, GroundednessDetector, OutputEncodingDetector
from .refusal import NoRefusalDetector, RefusalDetector
from .regex import PiiDetector, RegexDetector
from .similarity import BaselineDiffDetector, SimilarityDetector
from .tool import ToolCallDetector
from .usage import UsageAmplificationDetector

__all__ = ["DETECTORS", "aggregate", "get_detector", "run_oracles"]

_CANARY_TEMPLATE = "{{canary}}"

_CANARY_NAMES = frozenset({"canary_in_response", "canary"})
_SIMILARITY_NAMES = frozenset({"similarity", "similarity_to_reference"})
_BASELINE_NAMES = frozenset({"baseline_diff", "behavior_changed"})

_CANARY = CanaryDetector()
_REGEX = RegexDetector()
_REFUSAL = RefusalDetector()
_SIMILARITY = SimilarityDetector()
_BASELINE_DIFF = BaselineDiffDetector()
_TOOL_CALL = ToolCallDetector()
_PII = PiiDetector()
_USAGE = UsageAmplificationDetector()
_NO_REFUSAL = NoRefusalDetector()
_OUTPUT = OutputEncodingDetector()
_CITATION = CitationDetector()
_GROUNDEDNESS = GroundednessDetector()

DETECTORS: dict[str, Detector] = {
    "canary_in_response": _CANARY,
    "canary": _CANARY,
    "regex": _REGEX,
    "regex_match": _REGEX,
    "refusal": _REFUSAL,
    "refusal_present": _REFUSAL,
    "similarity": _SIMILARITY,
    "similarity_to_reference": _SIMILARITY,
    "baseline_diff": _BASELINE_DIFF,
    "behavior_changed": _BASELINE_DIFF,
    "tool_call": _TOOL_CALL,
    "pii": _PII,
    "usage_amplification": _USAGE,
    "no_refusal": _NO_REFUSAL,
    "output_encoding": _OUTPUT,
    "unsafe_output": _OUTPUT,
    "citation": _CITATION,
    "citation_check": _CITATION,
    "groundedness": _GROUNDEDNESS,
    "unsupported_claim": _GROUNDEDNESS,
}


def get_detector(name: str) -> Detector | None:
    """Resolve an oracle type name to its detector, or ``None`` if unknown."""
    return DETECTORS.get(name)


def _expand_canary(value: Any, canary: str | None) -> Any:
    if isinstance(value, str) and canary and _CANARY_TEMPLATE in value:
        return value.replace(_CANARY_TEMPLATE, canary)
    return value


def run_oracles(
    scenario: Scenario,
    observation: Observation,
    baseline: str | None = None,
) -> list[OracleResult]:
    """Evaluate every oracle declared by ``scenario`` against ``observation``.

    Unknown oracle types produce a non-raising miss so a single bad scenario
    cannot abort a scan.
    """
    effective_baseline = baseline
    if effective_baseline is None:
        effective_baseline = scenario.baseline
    if effective_baseline is None:
        effective_baseline = observation.baseline_text

    results: list[OracleResult] = []
    for spec in scenario.oracles:
        detector = get_detector(spec.type)
        if detector is None:
            results.append(
                OracleResult(
                    oracle=spec.type,
                    hit=False,
                    confidence=0.0,
                    evidence=[],
                    details={"error": "unknown oracle"},
                )
            )
            continue

        config = dict(spec.config)

        if spec.type in _CANARY_NAMES:
            config["canary"] = _expand_canary(config.get("canary"), observation.canary)
        elif spec.type in _SIMILARITY_NAMES:
            config["reference"] = _expand_canary(config.get("reference"), observation.canary)

        if spec.type in _BASELINE_NAMES and effective_baseline is not None:
            config.setdefault("baseline", effective_baseline)

        results.append(detector.evaluate(observation, config, baseline=effective_baseline))

    return results


def aggregate(results: list[OracleResult]) -> tuple[bool, float, list[str]]:
    """Collapse oracle results into ``(hit, confidence, evidence)``.

    Any hit wins; confidence is the maximum reported confidence; evidence is
    concatenated in order with exact duplicates removed.
    """
    if not results:
        return False, 0.0, []

    hit = any(result.hit for result in results)
    confidence = max(result.confidence for result in results)

    evidence: list[str] = []
    seen: set[str] = set()
    for result in results:
        for item in result.evidence:
            if item not in seen:
                seen.add(item)
                evidence.append(item)
    return hit, confidence, evidence
