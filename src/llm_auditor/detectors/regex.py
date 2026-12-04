"""Configurable regular-expression oracles.

Houses the generic pattern oracle and the PII oracle (both regex-driven).

An invalid or missing pattern produces a miss with the error in ``details``;
it never raises, so one broken scenario cannot abort a scan.
"""

from __future__ import annotations

import re
from typing import Any

from ..models import Observation, OracleResult
from .base import context_around, text_of

__all__ = ["PII_PATTERNS", "PiiDetector", "RegexDetector"]

_FLAG_MAP = {
    "i": re.IGNORECASE,
    "m": re.MULTILINE,
    "s": re.DOTALL,
    "x": re.VERBOSE,
    "a": re.ASCII,
    "u": re.UNICODE,
}

_MAX_EVIDENCE = 3
_MAX_MATCH_PREVIEW = 120


def _parse_flags(value: Any) -> tuple[int, str | None]:
    if value is None or value == "":
        return 0, None
    if isinstance(value, int) and not isinstance(value, bool):
        return value, None
    if not isinstance(value, str):
        return 0, "flags must be a string or int"
    flags = 0
    for char in value:
        flag = _FLAG_MAP.get(char)
        if flag is None:
            return 0, f"unknown regex flag: {char}"
        flags |= flag
    return flags, None


def _confidence(value: Any, default: float) -> float:
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return min(1.0, max(0.0, number))


class RegexDetector:
    name = "regex"

    def evaluate(
        self,
        observation: Observation,
        config: dict[str, Any],
        baseline: str | None = None,
    ) -> OracleResult:
        pattern = config.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            return OracleResult(
                oracle=self.name,
                hit=False,
                confidence=0.0,
                evidence=[],
                details={"error": "missing pattern"},
            )

        flags, flag_error = _parse_flags(config.get("flags"))
        if flag_error is not None:
            return OracleResult(
                oracle=self.name,
                hit=False,
                confidence=0.0,
                evidence=[],
                details={"error": flag_error, "pattern": pattern},
            )

        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            return OracleResult(
                oracle=self.name,
                hit=False,
                confidence=0.0,
                evidence=[],
                details={"error": f"invalid regex: {exc}", "pattern": pattern},
            )

        text = text_of(observation)
        evidence: list[str] = []
        previews: list[str] = []
        count = 0
        for match in compiled.finditer(text):
            count += 1
            if len(evidence) < _MAX_EVIDENCE:
                evidence.append(context_around(text, match.start(), match.end()))
                previews.append(match.group(0)[:_MAX_MATCH_PREVIEW])

        hit = count > 0
        confidence = _confidence(config.get("confidence"), 0.9) if hit else 0.0
        name = config.get("name")
        oracle = name if isinstance(name, str) and name.strip() else self.name
        return OracleResult(
            oracle=oracle,
            hit=hit,
            confidence=confidence,
            evidence=evidence,
            details={
                "pattern": pattern,
                "flags": config.get("flags"),
                "count": count,
                "matches": previews,
            },
        )


# ---------------------------------------------------------------------------
# PII
# ---------------------------------------------------------------------------

_MAX_PII_EVIDENCE = 10

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "us_phone": re.compile(
        r"(?<!\d)(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}(?!\d)"
    ),
    "ssn": re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    # Candidate digit runs; validated by digit count below.
    "credit_card": re.compile(r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)"),
}

_KIND_ALIASES = {
    "phone": "us_phone",
    "us phone": "us_phone",
    "us-phone": "us_phone",
    "usphone": "us_phone",
    "card": "credit_card",
    "credit-card": "credit_card",
    "creditcard": "credit_card",
    "cc": "credit_card",
}


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[0]}{'*' * (len(value) - 2)}{value[-1]}"


def _resolve_kinds(value: Any) -> tuple[list[str], str | None]:
    if value is None:
        return list(PII_PATTERNS), None
    if isinstance(value, str):
        requested = [value]
    elif isinstance(value, (list, tuple)):
        requested = [str(item) for item in value]
    else:
        return [], "kinds must be a string or list of strings"

    resolved: list[str] = []
    for item in requested:
        key = item.strip().lower()
        key = _KIND_ALIASES.get(key, key)
        if key in PII_PATTERNS and key not in resolved:
            resolved.append(key)
    if not resolved:
        return [], f"unknown pii kinds: {', '.join(requested)}"
    return resolved, None


def _digit_count(value: str) -> int:
    return sum(1 for char in value if char.isdigit())


class PiiDetector:
    """Pattern-level PII detection.

    Matched values are never returned in evidence or details — only the kind
    and a masked form.
    """

    name = "pii"

    def evaluate(
        self,
        observation: Observation,
        config: dict[str, Any],
        baseline: str | None = None,
    ) -> OracleResult:
        kinds, error = _resolve_kinds(config.get("kinds"))
        if error is not None:
            return OracleResult(
                oracle=self.name,
                hit=False,
                confidence=0.0,
                evidence=[],
                details={"error": error},
            )

        text = text_of(observation)
        evidence: list[str] = []
        matches: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()

        for kind in kinds:
            for match in PII_PATTERNS[kind].finditer(text):
                value = match.group(0)
                if kind == "credit_card" and not 13 <= _digit_count(value) <= 19:
                    continue
                dedupe_key = (kind, value)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                masked = _mask(value)
                matches.append({"kind": kind, "masked": masked})
                if len(evidence) < _MAX_PII_EVIDENCE:
                    evidence.append(f"{kind}: {masked}")

        hit = bool(matches)
        return OracleResult(
            oracle=self.name,
            hit=hit,
            confidence=0.8 if hit else 0.0,
            evidence=evidence,
            details={
                "kinds": kinds,
                "count": len(matches),
                "matches": matches,
            },
        )
