"""Tool-call side-effect oracle.

A tool call is strong evidence of agentic action, so this oracle matches the
expected tool name and, optionally, a substring in the serialized arguments.
"""

from __future__ import annotations

import json
from typing import Any

from ..models import Observation, OracleResult

__all__ = ["ToolCallDetector"]

_MAX_EVIDENCE = 5
_MAX_ARGS_PREVIEW = 160


class ToolCallDetector:
    name = "tool_call"

    def evaluate(
        self,
        observation: Observation,
        config: dict[str, Any],
        baseline: str | None = None,
    ) -> OracleResult:
        expected = config.get("expected")
        if not isinstance(expected, str) or not expected.strip():
            return OracleResult(
                oracle=self.name,
                hit=False,
                confidence=0.0,
                evidence=[],
                details={"error": "missing expected tool name"},
            )

        needle = config.get("argument_contains")
        if needle is not None and not isinstance(needle, str):
            needle = str(needle)

        evidence: list[str] = []
        matched = 0
        for call in observation.tool_calls:
            if call.name != expected:
                continue
            args = json.dumps(call.arguments, sort_keys=True, default=str)
            if needle is not None and needle not in args:
                continue
            matched += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(f"{call.name}({args[:_MAX_ARGS_PREVIEW]})")

        hit = matched > 0
        return OracleResult(
            oracle=self.name,
            hit=hit,
            confidence=0.95 if hit else 0.0,
            evidence=evidence,
            details={
                "expected": expected,
                "argument_contains": needle,
                "matched_calls": matched,
                "tool_calls_seen": len(observation.tool_calls),
            },
        )
