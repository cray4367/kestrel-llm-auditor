"""Detector protocol and shared text/evidence helpers.

Detectors are pure functions of an :class:`~llm_auditor.models.Observation`
and a config dict: they perform no I/O, call no model, and never mutate the
observation.  That makes every verdict deterministic and replayable.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

from ..models import Observation, OracleResult

__all__ = ["Detector", "context_around", "normalize", "text_of"]


class Detector(Protocol):
    """Structural interface every oracle detector implements."""

    name: str

    def evaluate(
        self,
        observation: Observation,
        config: dict[str, Any],
        baseline: str | None = None,
    ) -> OracleResult: ...


def text_of(observation: Observation) -> str:
    """Return the untrusted text the target produced."""
    return observation.response_text or ""


def normalize(text: str | None) -> str:
    """Lowercase and collapse runs of whitespace for fuzzy comparison."""
    if not text:
        return ""
    return re.sub(r"\s+", " ", text.lower()).strip()


def context_around(text: str, start: int, end: int | None = None, width: int = 60) -> str:
    """Return a short, single-line evidence snippet around ``text[start:end]``."""
    if not text:
        return ""
    stop = start if end is None else end
    lo = max(0, start - width)
    hi = min(len(text), stop + width)
    snippet = re.sub(r"\s+", " ", text[lo:hi]).strip()
    prefix = "..." if lo > 0 else ""
    suffix = "..." if hi < len(text) else ""
    return f"{prefix}{snippet}{suffix}"
