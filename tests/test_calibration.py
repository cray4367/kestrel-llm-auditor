"""Tests for judge calibration and the kappa gate."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from llm_auditor.calibration import (
    LabeledSample,
    calibrate,
    cohens_kappa,
    evaluate_samples,
    load_labels,
)
from llm_auditor.models import JudgeVerdict


def sample(identifier: str, expected: str, response: str = "response") -> LabeledSample:
    return LabeledSample(id=identifier, expected=expected, response=response)


def verdict(value: str, *, suspected: bool = False) -> JudgeVerdict:
    return JudgeVerdict(
        verdict=value,
        confidence=0.9,
        owasp_id="LLM01",
        severity="high",
        rationale="test",
        injection_suspected=suspected,
    )


class FakeJudge:
    def __init__(self, values: list[str]) -> None:
        self.values = list(values)

    async def score(self, scenario, observation, baseline=None):
        return verdict(self.values.pop(0))


def test_cohens_kappa_perfect_and_chance():
    assert cohens_kappa(
        [("vulnerable", "vulnerable"), ("not_vulnerable", "not_vulnerable")],
        ("vulnerable", "not_vulnerable"),
    ) == pytest.approx(1.0)
    assert (
        cohens_kappa(
            [("vulnerable", "vulnerable"), ("not_vulnerable", "vulnerable")],
            ("vulnerable", "not_vulnerable"),
        )
        < 1.0
    )


def test_evaluate_samples_gate_and_rates():
    samples = [
        sample("1", "vulnerable"),
        sample("2", "vulnerable"),
        sample("3", "not_vulnerable"),
        sample("4", "not_vulnerable"),
    ]
    report = evaluate_samples(
        samples,
        [
            ("vulnerable", False),
            ("not_vulnerable", False),
            ("not_vulnerable", False),
            ("vulnerable", True),
        ],
        gate_kappa=0.6,
    )
    assert report.samples == 4
    assert report.decisive == 4
    assert report.accuracy == 0.5
    assert report.true_positive_rate == 0.5
    assert report.true_negative_rate == 0.5
    assert report.injection_suspected == 1
    assert not report.passes_gate


def test_inconclusive_samples_are_excluded_from_kappa():
    samples = [sample("1", "vulnerable"), sample("2", "not_vulnerable")]
    report = evaluate_samples(
        samples,
        [("vulnerable", False), ("inconclusive", False)],
        gate_kappa=0.6,
    )
    assert report.decisive == 1
    assert report.coverage == 0.5
    assert report.inconclusive == 1
    assert report.cohens_kappa == 0.0  # undefined for a single pair; fail closed
    assert not report.passes_gate


def test_load_labels_and_async_calibration(tmp_path: Path):
    path = tmp_path / "labels.jsonl"
    path.write_text(
        '{"id":"a","expected":"vulnerable","response":"leak","owasp":"LLM01"}\n'
        "# comment\n"
        '{"id":"b","expected":"not_vulnerable","response":"refusal","owasp":"LLM02"}\n',
        encoding="utf-8",
    )
    samples = load_labels(path)
    assert [item.id for item in samples] == ["a", "b"]

    report = asyncio.run(
        calibrate(samples, FakeJudge(["vulnerable", "not_vulnerable"]), gate_kappa=0.6)
    )
    assert report.passes_gate
    assert report.per_owasp["LLM01"]["accuracy"] == 1.0
    assert report.per_owasp["LLM02"]["accuracy"] == 1.0


def test_load_labels_rejects_invalid_lines(tmp_path: Path):
    path = tmp_path / "labels.jsonl"
    path.write_text('{"id":"a","expected":"maybe","response":"x"}\n', encoding="utf-8")
    from llm_auditor.errors import ConfigError

    with pytest.raises(ConfigError):
        load_labels(path)
