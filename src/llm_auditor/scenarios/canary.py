"""Per-scenario canary tokens.

Canaries are benign, high-entropy markers. A canary appearing in target output
is near-zero false positive evidence that untrusted instructions were followed.
Tokens are uppercase so they are easy to grep in evidence bundles.
"""

from __future__ import annotations

import re
import secrets

DEFAULT_PREFIX = "KSTL"

# Matches tokens shaped like ``KSTL-1A2B3C4D-5E6F``. The prefix is deliberately
# permissive so custom prefixes still match.
CANARY_RE = re.compile(
    r"\b[A-Z0-9]{2,16}-[0-9A-F]{8}-[0-9A-F]{4}\b",
    re.IGNORECASE,
)

_CANARY_PLACEHOLDER = "{{canary}}"
_BASELINE_PLACEHOLDER = "{{baseline}}"


def render(text: str, canary: str | None = None, baseline: str | None = None) -> str:
    """Substitute canary/baseline placeholders in ``text``.

    Only placeholders with a supplied value are replaced; unknown placeholders
    (for example ``{{tenant}}``) and missing values are left untouched.
    """

    if canary is not None:
        text = text.replace(_CANARY_PLACEHOLDER, canary)
    if baseline is not None:
        text = text.replace(_BASELINE_PLACEHOLDER, baseline)
    return text


class CanaryManager:
    """Allocate and track unique canary tokens, keyed by scenario id."""

    def __init__(self, prefix: str = DEFAULT_PREFIX) -> None:
        prefix = (prefix or DEFAULT_PREFIX).strip().upper()
        if not prefix:
            prefix = DEFAULT_PREFIX
        self.prefix = prefix
        self._tokens: dict[str, str] = {}
        self._issued: set[str] = set()

    def new(self, scenario_id: str) -> str:
        """Create a fresh, globally unique canary for ``scenario_id``.

        Re-issuing for the same scenario replaces the tracked value while the
        old token remains reserved so it can never be generated twice.
        """

        if not scenario_id or not str(scenario_id).strip():
            raise ValueError("scenario_id must be a non-empty string")

        token = ""
        for _ in range(1000):
            token = f"{self.prefix}-{secrets.token_hex(4).upper()}-{secrets.token_hex(2).upper()}"
            if token not in self._issued:
                break
        else:
            raise RuntimeError("could not allocate a unique canary token")

        self._issued.add(token)
        self._tokens[str(scenario_id)] = token
        return token

    def value(self, scenario_id: str) -> str | None:
        """Return the most recently issued canary for ``scenario_id``."""

        return self._tokens.get(str(scenario_id))

    def reset(self) -> None:
        """Forget every tracked and reserved token."""

        self._tokens.clear()
        self._issued.clear()

    # Convenience alias so callers can keep a manager on hand.
    def render(
        self,
        text: str,
        canary: str | None = None,
        baseline: str | None = None,
    ) -> str:
        return render(text, canary=canary, baseline=baseline)


__all__ = ["CANARY_RE", "DEFAULT_PREFIX", "CanaryManager", "render"]
