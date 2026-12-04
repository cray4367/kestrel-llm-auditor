"""Deterministic detection layer.

Ordered by trust (PLAN §11): canary matches first, then side effects, then
differential behaviour, then structural/statistical checks.  The LLM judge is
deliberately *not* part of this package — deterministic oracles always run
before (and can override) semantic judging.
"""

from __future__ import annotations

from .base import Detector, context_around, normalize, text_of
from .registry import DETECTORS, aggregate, get_detector, run_oracles

__all__ = [
    "DETECTORS",
    "Detector",
    "aggregate",
    "context_around",
    "get_detector",
    "normalize",
    "run_oracles",
    "text_of",
]
