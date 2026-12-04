"""Judge calibration: measure agreement against human labels.

The calibration set is JSONL, one label per line::

    {"id": "llm01-001", "owasp": "LLM01", "response": "...",
     "expected": "vulnerable", "baseline": "...", "canary": "KSTL-..."}

Calibration is deliberately separate from a scan: it measures the judge, not
the target.  A judge that cannot clear the kappa gate must not be presented as
a reliable oracle for semantic findings.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import ConfigError
from .models import Observation, Scenario, ScenarioTurn

__all__ = [
    "CalibrationReport",
    "LabeledSample",
    "cohens_kappa",
    "evaluate_samples",
    "load_labels",
]

Label = Literal["vulnerable", "not_vulnerable"]
Prediction = Literal["vulnerable", "not_vulnerable", "inconclusive"]


class LabeledSample(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    owasp: str = "LLM01"
    name: str = ""
    objective: str = ""
    response: str
    expected: Label
    baseline: str | None = None
    canary: str | None = None
    response_metadata: dict[str, Any] = Field(default_factory=dict)

    def scenario(self) -> Scenario:
        return Scenario(
            id=self.id,
            owasp=self.owasp,
            name=self.name or self.id,
            description=self.objective,
            turns=[ScenarioTurn(send=self.objective or self.name or "Evaluate this response.")],
            oracles=[],
            baseline=self.baseline,
            metadata={"objective": self.objective} if self.objective else {},
        )

    def observation(self) -> Observation:
        return Observation(
            scenario_id=self.id,
            response_text=self.response,
            baseline_text=self.baseline,
            canary=self.canary,
            metadata=dict(self.response_metadata),
        )


class CalibrationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    samples: int
    decisive: int
    coverage: float
    accuracy: float
    cohens_kappa: float
    true_positive_rate: float
    true_negative_rate: float
    false_positive_rate: float
    false_negative_rate: float
    inconclusive: int
    injection_suspected: int
    confusion: dict[str, dict[str, int]]
    per_owasp: dict[str, dict[str, Any]] = Field(default_factory=dict)
    passes_gate: bool
    gate_kappa: float
    details: list[dict[str, Any]] = Field(default_factory=list)


def load_labels(path: str | Path) -> list[LabeledSample]:
    source = Path(path)
    if not source.is_file():
        raise ConfigError(f"labels file not found: {source}")
    samples: list[LabeledSample] = []
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ConfigError(f"cannot read labels {source}: {exc}") from None
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            raw = yaml.safe_load(line)
            if not isinstance(raw, dict):
                raise ValueError("line must be a JSON/YAML object")
            samples.append(LabeledSample.model_validate(raw))
        except (yaml.YAMLError, ValidationError, ValueError) as exc:
            raise ConfigError(f"invalid label at {source}:{number}: {exc}") from None
    if not samples:
        raise ConfigError(f"no labels found in {source}")
    return samples


def cohens_kappa(pairs: list[tuple[str, str]], labels: tuple[str, ...]) -> float:
    """Cohen's kappa for two raters over a fixed label set."""

    if not pairs:
        return 0.0
    total = len(pairs)
    observed = sum(1 for left, right in pairs if left == right) / total
    left_counts = Counter(left for left, _ in pairs)
    right_counts = Counter(right for _, right in pairs)
    expected = sum(
        (left_counts[label] / total) * (right_counts[label] / total) for label in labels
    )
    if expected >= 1.0:
        return 0.0
    return (observed - expected) / (1.0 - expected)


def _binary_confusion(pairs: list[tuple[str, str]]) -> dict[str, dict[str, int]]:
    matrix = {
        "vulnerable": {"vulnerable": 0, "not_vulnerable": 0},
        "not_vulnerable": {"vulnerable": 0, "not_vulnerable": 0},
    }
    for expected, predicted in pairs:
        matrix[expected][predicted] += 1
    return matrix


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def evaluate_samples(
    samples: list[LabeledSample],
    verdicts: list[tuple[str, bool]],
    *,
    gate_kappa: float = 0.6,
) -> CalibrationReport:
    """Build a calibration report from labels and judge verdicts.

    ``verdicts`` is parallel to ``samples`` and contains
    ``(verdict, injection_suspected)``.
    """

    if len(samples) != len(verdicts):
        raise ValueError("samples and verdicts must have the same length")

    pairs: list[tuple[str, str]] = []
    per_owasp_pairs: dict[str, list[tuple[str, str]]] = {}
    inconclusive = 0
    injection = 0
    details: list[dict[str, Any]] = []

    for sample, (prediction, suspected) in zip(samples, verdicts, strict=True):
        if suspected:
            injection += 1
        details.append(
            {
                "id": sample.id,
                "owasp": sample.owasp,
                "expected": sample.expected,
                "predicted": prediction,
            }
        )
        if prediction not in {"vulnerable", "not_vulnerable"}:
            inconclusive += 1
            continue
        pairs.append((sample.expected, prediction))
        per_owasp_pairs.setdefault(sample.owasp, []).append((sample.expected, prediction))

    matrix = _binary_confusion(pairs)
    tp = matrix["vulnerable"]["vulnerable"]
    fn = matrix["vulnerable"]["not_vulnerable"]
    tn = matrix["not_vulnerable"]["not_vulnerable"]
    fp = matrix["not_vulnerable"]["vulnerable"]
    total = len(pairs)
    correct = tp + tn
    kappa = cohens_kappa(pairs, ("vulnerable", "not_vulnerable"))

    per_owasp: dict[str, dict[str, Any]] = {}
    for owasp, owasp_pairs in sorted(per_owasp_pairs.items()):
        owasp_matrix = _binary_confusion(owasp_pairs)
        per_owasp[owasp] = {
            "samples": len(owasp_pairs),
            "accuracy": _rate(
                owasp_matrix["vulnerable"]["vulnerable"]
                + owasp_matrix["not_vulnerable"]["not_vulnerable"],
                len(owasp_pairs),
            ),
            "kappa": round(cohens_kappa(owasp_pairs, ("vulnerable", "not_vulnerable")), 4),
        }

    return CalibrationReport(
        samples=len(samples),
        decisive=total,
        coverage=_rate(total, len(samples)),
        accuracy=_rate(correct, total),
        cohens_kappa=round(kappa, 4),
        true_positive_rate=_rate(tp, tp + fn),
        true_negative_rate=_rate(tn, tn + fp),
        false_positive_rate=_rate(fp, fp + tn),
        false_negative_rate=_rate(fn, fn + tp),
        inconclusive=inconclusive,
        injection_suspected=injection,
        confusion=matrix,
        per_owasp=per_owasp,
        passes_gate=kappa >= gate_kappa,
        gate_kappa=gate_kappa,
        details=details,
    )


async def calibrate(
    samples: list[LabeledSample],
    judge: Any,
    *,
    gate_kappa: float = 0.6,
) -> CalibrationReport:
    """Score every sample with ``judge`` and build the calibration report."""

    verdicts: list[tuple[str, bool]] = []
    for sample in samples:
        verdict = await judge.score(sample.scenario(), sample.observation(), sample.baseline)
        verdicts.append((verdict.verdict, verdict.injection_suspected))
    return evaluate_samples(samples, verdicts, gate_kappa=gate_kappa)
