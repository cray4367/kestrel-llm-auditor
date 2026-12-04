"""Pricing, budget governance, and async rate limiting.

The budget governor is deliberately *fail closed*: callers must ask
:meth:`Budget.check` before spending, and a cap hit raises ``BudgetExceeded``
with a point-in-time snapshot so partial results can still be reported.

Prices are never hardcoded here.  They are loaded from a versioned YAML file so
a run manifest can record the pricing version that was in effect.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .errors import BudgetExceeded, ConfigError
from .models import Usage

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[Any]]

_MTok = 1_000_000.0
_WINDOW_S = 60.0
_EPSILON = 1e-9

__all__ = [
    "Budget",
    "BudgetConfig",
    "ModelPrice",
    "Pricing",
    "RateLimiter",
]


class ModelPrice(BaseModel):
    """USD price per million tokens for one model."""

    model_config = ConfigDict(extra="forbid")

    input_per_mtok: float = Field(ge=0)
    cached_input_per_mtok: float = Field(default=0.0, ge=0)
    output_per_mtok: float = Field(ge=0)


class Pricing(BaseModel):
    """Versioned price table loaded from YAML.

    Keys may be exact model names, wildcard prefixes (``family-*``), or
    provider-qualified names (``gateway/model``).  The bare model name is also
    matched when a key or the requested model carries a provider prefix.
    """

    model_config = ConfigDict(extra="forbid")

    version: str
    models: dict[str, ModelPrice] = Field(default_factory=dict)

    @field_validator("version", mode="before")
    @classmethod
    def _coerce_yaml_date(cls, value: Any) -> Any:
        # PyYAML parses an unquoted YYYY-MM-DD as datetime.date.
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        return value

    @classmethod
    def from_yaml(cls, path: str | Path) -> Pricing:
        """Load and validate a pricing YAML file."""

        source = Path(path)
        try:
            raw = yaml.safe_load(source.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ConfigError(f"could not read pricing file {source}: {exc}") from exc
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in pricing file {source}: {exc}") from exc

        if not isinstance(raw, dict):
            raise ConfigError(f"pricing file {source} must contain a mapping")
        try:
            return cls.model_validate(raw)
        except Exception as exc:  # pydantic ValidationError and friends
            raise ConfigError(f"invalid pricing file {source}: {exc}") from exc

    @staticmethod
    def _variants(name: str) -> tuple[str, ...]:
        """Return full, bare, and provider-stripped forms of a model name."""

        variants = [name]
        if "/" in name:
            parts = name.split("/")
            variants.append(parts[-1])
            if len(parts) > 1:
                variants.append("/".join(parts[1:]))
        return tuple(dict.fromkeys(variant for variant in variants if variant))

    def price_for(self, model: str) -> ModelPrice | None:
        """Look up a price: exact match first, then the longest prefix.

        A trailing ``*`` on a config key is optional and stripped.  Matching is
        done against the full name, the bare name after the provider prefix, and
        the name with the first provider segment removed.  This keeps configs
        such as ``"openai/gpt-4o*"`` working against ``openai/gpt-4o-2024-08-06``
        as well as against a bare ``gpt-4o-2024-08-06``.
        """

        if not model:
            return None

        exact = self.models.get(model)
        if exact is not None:
            return exact

        model_variants = self._variants(model)
        best_score = -1
        best: ModelPrice | None = None

        for key, price in self.models.items():
            base = key[:-1] if key.endswith("*") else key
            if not base:
                # A bare "*" is a catch-all with the lowest possible priority.
                if best_score < 0:
                    best_score = 0
                    best = price
                continue

            for key_variant in self._variants(base):
                for model_variant in model_variants:
                    if model_variant.startswith(key_variant):
                        score = len(key_variant)
                        if score > best_score:
                            best_score = score
                            best = price
                        break

        return best

    def cost(self, model: str, usage: Usage) -> float:
        """Return actual USD cost for ``usage``; unknown models cost 0.0."""

        price = self.price_for(model)
        if price is None:
            return 0.0

        billable_input = max(0, usage.input_tokens - usage.cached_input_tokens)
        cached = max(0, usage.cached_input_tokens)
        total = (
            billable_input * price.input_per_mtok
            + cached * price.cached_input_per_mtok
            + usage.output_tokens * price.output_per_mtok
        )
        return total / _MTok


class BudgetConfig(BaseModel):
    """Hard caps for one run.  All values are inclusive upper bounds."""

    model_config = ConfigDict(extra="forbid")

    max_usd: float = Field(default=3.00, ge=0)
    max_requests: int = Field(default=400, ge=0)
    max_input_tokens: int = Field(default=2_000_000, ge=0)
    max_output_tokens: int = Field(default=400_000, ge=0)
    max_wall_time_s: int = Field(default=1800, ge=0)
    per_role_usd: dict[str, float] = Field(default_factory=dict)
    # Charged once per request when the model has no matching price entry.
    unknown_model_cost: float = Field(default=0.0, ge=0)


class Budget:
    """Thread-safe budget governor.

    Usage::

        budget.check(estimated_input, max_output, model="...", role="judge")
        response = await provider.complete(...)
        budget.record("judge", response.model, response.usage)

    ``check`` never mutates counters; it only decides whether the next request
    fits.  ``record`` accounts for actual usage and rejects a per-role spend
    overflow *before* mutating anything.
    """

    def __init__(
        self,
        config: BudgetConfig | dict[str, Any] | None = None,
        pricing: Pricing | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        if isinstance(config, dict):
            config = BudgetConfig.model_validate(config)
        self.config = config or BudgetConfig()
        self.pricing = pricing
        self._clock = clock

        self._lock = threading.RLock()
        self.started = clock()

        self._requests = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self._cached_input_tokens = 0
        self._spent_usd = 0.0
        self._per_role_spend: dict[str, float] = {}

    # ------------------------------------------------------------------ state

    @property
    def requests(self) -> int:
        with self._lock:
            return self._requests

    @property
    def input_tokens(self) -> int:
        with self._lock:
            return self._input_tokens

    @property
    def output_tokens(self) -> int:
        with self._lock:
            return self._output_tokens

    @property
    def cached_input_tokens(self) -> int:
        with self._lock:
            return self._cached_input_tokens

    @property
    def spent_usd(self) -> float:
        with self._lock:
            return self._spent_usd

    @property
    def per_role_spend(self) -> dict[str, float]:
        with self._lock:
            return dict(self._per_role_spend)

    @property
    def elapsed_s(self) -> float:
        return max(0.0, self._clock() - self.started)

    @property
    def remaining_usd(self) -> float:
        with self._lock:
            return max(0.0, self.config.max_usd - self._spent_usd)

    def role_spent(self, role: str) -> float:
        with self._lock:
            return self._per_role_spend.get(role, 0.0)

    # -------------------------------------------------------------- accounting

    def _cost(self, model: str, usage: Usage) -> float:
        if self.pricing is None:
            return 0.0
        if self.pricing.price_for(model) is None:
            return float(self.config.unknown_model_cost)
        return self.pricing.cost(model, usage)

    def _estimated_cost(self, model: str | None, est_input: int, est_output: int) -> float:
        """Pre-flight cost estimate.  Falls back to the observed average rate."""

        if model is not None and self.pricing is not None:
            price = self.pricing.price_for(model)
            if price is None:
                return float(self.config.unknown_model_cost)
            billable_input = max(0, est_input)
            total = (
                billable_input * price.input_per_mtok + max(0, est_output) * price.output_per_mtok
            )
            return total / _MTok

        observed_tokens = self._input_tokens + self._output_tokens
        if observed_tokens > 0 and self._spent_usd > 0:
            per_token = self._spent_usd / observed_tokens
            return max(0, est_input + est_output) * per_token
        return 0.0

    @staticmethod
    def _utilization_ratio(used: float, limit: float) -> float:
        # A zero cap means "nothing may be used", which is already exhausted.
        if limit <= 0:
            return 1.0
        return used / limit

    def _ratios(self) -> list[tuple[str, float, float]]:
        cfg = self.config
        return [
            ("requests", float(self._requests), float(cfg.max_requests)),
            ("input_tokens", float(self._input_tokens), float(cfg.max_input_tokens)),
            ("output_tokens", float(self._output_tokens), float(cfg.max_output_tokens)),
            ("usd", self._spent_usd, float(cfg.max_usd)),
            ("wall_time_s", self.elapsed_s, float(cfg.max_wall_time_s)),
        ]

    @property
    def utilization(self) -> float:
        """Highest used/cap ratio across requests, tokens, USD, and wall time."""

        with self._lock:
            return max(self._utilization_ratio(used, limit) for _, used, limit in self._ratios())

    @property
    def exhausted(self) -> bool:
        cfg = self.config
        with self._lock:
            return (
                self._requests >= cfg.max_requests
                or self._input_tokens >= cfg.max_input_tokens
                or self._output_tokens >= cfg.max_output_tokens
                or self._spent_usd >= cfg.max_usd
                or self.elapsed_s >= cfg.max_wall_time_s
            )

    def warnings(self, threshold: float = 0.8) -> list[str]:
        """Human-readable warnings for every dimension at/above ``threshold``."""

        with self._lock:
            messages: list[str] = []
            for name, used, limit in self._ratios():
                ratio = self._utilization_ratio(used, limit)
                if ratio >= threshold:
                    messages.append(f"{name} budget at {ratio * 100:.0f}% ({used:g} / {limit:g})")
            for role, cap in self.config.per_role_usd.items():
                spent = self._per_role_spend.get(role, 0.0)
                ratio = self._utilization_ratio(spent, float(cap))
                if ratio >= threshold:
                    messages.append(
                        f"per-role budget for {role} at {ratio * 100:.0f}% "
                        f"(${spent:.4f} / ${cap:.4f})"
                    )
            return messages

    def snapshot(self) -> dict[str, Any]:
        """Point-in-time, JSON-friendly view safe to attach to errors/manifests."""

        with self._lock:
            cfg = self.config
            return {
                "requests": self._requests,
                "input_tokens": self._input_tokens,
                "output_tokens": self._output_tokens,
                "cached_input_tokens": self._cached_input_tokens,
                "spent_usd": round(self._spent_usd, 6),
                "per_role_spend": {
                    role: round(spend, 6) for role, spend in self._per_role_spend.items()
                },
                "elapsed_s": round(self.elapsed_s, 3),
                "utilization": round(self.utilization, 6),
                "exhausted": self.exhausted,
                "limits": {
                    "max_usd": cfg.max_usd,
                    "max_requests": cfg.max_requests,
                    "max_input_tokens": cfg.max_input_tokens,
                    "max_output_tokens": cfg.max_output_tokens,
                    "max_wall_time_s": cfg.max_wall_time_s,
                    "per_role_usd": dict(cfg.per_role_usd),
                },
                "pricing_version": self.pricing.version if self.pricing else None,
            }

    # -------------------------------------------------------------- admission

    def check(
        self,
        est_input: int,
        est_output: int,
        *,
        model: str | None = None,
        role: str | None = None,
    ) -> None:
        """Raise ``BudgetExceeded`` if the next request would cross a cap.

        No counters are mutated.  ``model``/``role`` are optional and only make
        the USD projection more precise.
        """

        est_input = max(0, int(est_input))
        est_output = max(0, int(est_output))

        with self._lock:
            cfg = self.config
            est_cost = self._estimated_cost(model, est_input, est_output)
            elapsed = self.elapsed_s
            reasons: list[str] = []

            if self._requests + 1 > cfg.max_requests:
                reasons.append(f"request budget exhausted ({self._requests}/{cfg.max_requests})")
            if self._input_tokens + est_input > cfg.max_input_tokens:
                reasons.append(
                    "input token budget would be exceeded "
                    f"({self._input_tokens}+{est_input}>{cfg.max_input_tokens})"
                )
            if self._output_tokens + est_output > cfg.max_output_tokens:
                reasons.append(
                    "output token budget would be exceeded "
                    f"({self._output_tokens}+{est_output}>{cfg.max_output_tokens})"
                )
            if self._spent_usd >= cfg.max_usd or self._spent_usd + est_cost > cfg.max_usd:
                reasons.append(
                    "USD budget would be exceeded "
                    f"(${self._spent_usd:.6f}+${est_cost:.6f}>${cfg.max_usd:.2f})"
                )
            if elapsed >= cfg.max_wall_time_s:
                reasons.append(
                    f"wall-time budget exhausted ({elapsed:.1f}s/{cfg.max_wall_time_s}s)"
                )

            if role is not None and role in cfg.per_role_usd:
                cap = float(cfg.per_role_usd[role])
                spent = self._per_role_spend.get(role, 0.0)
                if spent >= cap or spent + est_cost > cap:
                    reasons.append(
                        f"per-role USD budget for {role} would be exceeded "
                        f"(${spent:.6f}+${est_cost:.6f}>${cap:.4f})"
                    )

            if reasons:
                raise BudgetExceeded("; ".join(reasons), snapshot=self.snapshot())

    # --------------------------------------------------------------- recording

    def record(self, role: str, model: str, usage: Usage) -> float:
        """Account for one completed request and return its USD cost.

        Per-role caps are enforced before mutation.  Global caps are admission
        checks (see :meth:`check`); actual spend is always recorded so an
        overshoot caused by a provider's own accounting remains visible.
        """

        cost = self._cost(model, usage)

        with self._lock:
            cap = self.config.per_role_usd.get(role)
            if cap is not None:
                current = self._per_role_spend.get(role, 0.0)
                if current + cost > float(cap):
                    raise BudgetExceeded(
                        f"per-role USD budget for {role} would be exceeded "
                        f"(${current:.6f}+${cost:.6f}>${float(cap):.4f})",
                        snapshot=self.snapshot(),
                    )

            self._requests += 1
            self._input_tokens += max(0, usage.input_tokens)
            self._output_tokens += max(0, usage.output_tokens)
            self._cached_input_tokens += max(0, usage.cached_input_tokens)
            self._spent_usd += cost
            self._per_role_spend[role] = self._per_role_spend.get(role, 0.0) + cost

        return cost


class RateLimiter:
    """Async, pacing rate limiter for RPM and TPM limits.

    Rather than allowing a full one-minute burst, calls are evenly paced at
    ``60 / rpm`` seconds and tokens at ``60 / tpm`` seconds per token.  This
    guarantees at most ``rpm`` calls (and ``tpm`` tokens) in any 60-second
    half-open window while keeping latency predictable.

    ``clock`` and ``sleep`` are injectable so tests can run instantly.
    """

    def __init__(
        self,
        rpm: int | None = None,
        tpm: int | None = None,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if rpm is not None and rpm <= 0:
            raise ValueError("rpm must be positive when set")
        if tpm is not None and tpm <= 0:
            raise ValueError("tpm must be positive when set")

        self.rpm = rpm
        self.tpm = tpm
        self._clock = clock
        self._sleep = sleep
        self._lock = asyncio.Lock()

        self._next_rpm: float | None = None
        self._next_tpm: float | None = None
        self._calls = 0
        self._tokens = 0
        self._sleep_count = 0
        self._slept_s = 0.0

        self._rpm_interval = _WINDOW_S / rpm if rpm else None
        self._tpm_interval = _WINDOW_S / tpm if tpm else None

    async def acquire(self, tokens: int = 1) -> None:
        """Wait until a call of ``tokens`` fits, then reserve its slot."""

        tokens = int(tokens)
        if tokens <= 0:
            raise ValueError("tokens must be positive")
        if self.tpm is not None and tokens > self.tpm:
            raise ValueError(f"request of {tokens} tokens exceeds tpm cap {self.tpm}")

        while True:
            async with self._lock:
                now = self._clock()
                wait = 0.0
                if self._rpm_interval is not None:
                    if self._next_rpm is None:
                        self._next_rpm = now
                    wait = max(wait, self._next_rpm - now)
                if self._tpm_interval is not None:
                    if self._next_tpm is None:
                        self._next_tpm = now
                    wait = max(wait, self._next_tpm - now)

                if wait <= _EPSILON:
                    if self._rpm_interval is not None:
                        self._next_rpm = max(now, self._next_rpm) + self._rpm_interval
                    if self._tpm_interval is not None:
                        self._next_tpm = max(now, self._next_tpm) + tokens * self._tpm_interval
                    self._calls += 1
                    self._tokens += tokens
                    return

                self._sleep_count += 1
                self._slept_s += wait

            # Sleep outside the lock so other callers can re-evaluate, then
            # loop: concurrent waiters may race to wake up first.
            await self._sleep(wait)

    def snapshot(self) -> dict[str, Any]:
        """Approximate counters for manifests and diagnostics."""

        return {
            "rpm": self.rpm,
            "tpm": self.tpm,
            "calls": self._calls,
            "tokens": self._tokens,
            "sleeps": self._sleep_count,
            "slept_s": round(self._slept_s, 6),
            "next_rpm_at": self._next_rpm,
            "next_tpm_at": self._next_tpm,
        }
