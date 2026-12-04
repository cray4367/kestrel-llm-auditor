"""Offline unit tests for pricing, budgets, and rate limiting.

No provider network calls and no real sleeping.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from llm_auditor.budget import Budget, BudgetConfig, ModelPrice, Pricing, RateLimiter
from llm_auditor.errors import BudgetExceeded, ConfigError
from llm_auditor.models import Usage

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PRICING = ROOT / "pricing.example.yaml"


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_sleeper(clock: FakeClock):
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        sleeps.append(delay)
        clock.advance(delay)

    return sleep, sleeps


def small_pricing() -> Pricing:
    return Pricing(
        version="test",
        models={
            "example-small": ModelPrice(
                input_per_mtok=0.15,
                cached_input_per_mtok=0.075,
                output_per_mtok=0.60,
            ),
            "example-large": ModelPrice(
                input_per_mtok=3.00,
                cached_input_per_mtok=1.50,
                output_per_mtok=15.00,
            ),
        },
    )


# --------------------------------------------------------------------- pricing


def test_cost_math_includes_cached_tokens():
    pricing = small_pricing()
    usage = Usage(input_tokens=1_000, output_tokens=500, cached_input_tokens=400)

    # billable input = 600 @ $0.15/M, cached = 400 @ $0.075/M,
    # output = 500 @ $0.60/M  =>  90 + 30 + 300 nano-dollars per token group.
    assert pricing.cost("example-small", usage) == pytest.approx(0.00042)


def test_cost_clamps_cached_tokens_above_input():
    pricing = small_pricing()
    usage = Usage(input_tokens=100, output_tokens=100, cached_input_tokens=500)

    # No negative billable input; cached tokens are still priced at the cache rate.
    expected = (500 * 0.075 + 100 * 0.60) / 1_000_000
    assert pricing.cost("example-small", usage) == pytest.approx(expected)


def test_price_lookup_exact_prefix_and_unknown():
    pricing = Pricing(
        version="test",
        models={
            "example-small": ModelPrice(input_per_mtok=1.0, output_per_mtok=2.0),
            "gateway/example-small*": ModelPrice(input_per_mtok=3.0, output_per_mtok=4.0),
            "example-large": ModelPrice(input_per_mtok=5.0, output_per_mtok=6.0),
        },
    )

    assert pricing.price_for("example-small").input_per_mtok == 1.0
    # Longest prefix wins over the bare key.
    assert pricing.price_for("gateway/example-small-v2").input_per_mtok == 3.0
    assert pricing.price_for("example-small-v2").input_per_mtok == 1.0
    assert pricing.price_for("no-such-model") is None
    assert pricing.cost("no-such-model", Usage(input_tokens=1_000)) == 0.0


def test_load_example_pricing_yaml():
    pricing = Pricing.from_yaml(EXAMPLE_PRICING)

    assert pricing.version == "2026-12-01"
    small = pricing.price_for("example-small")
    assert small is not None
    assert small.input_per_mtok == pytest.approx(0.15)
    assert small.cached_input_per_mtok == pytest.approx(0.075)
    assert small.output_per_mtok == pytest.approx(0.60)

    large = pricing.price_for("example-large")
    assert large is not None
    one_mtok = Usage(input_tokens=1_000_000, output_tokens=1_000_000)
    assert pricing.cost("example-large", one_mtok) == pytest.approx(18.0)
    assert pricing.price_for("not-in-the-file") is None


def test_pricing_from_yaml_rejects_garbage(tmp_path):
    bad = tmp_path / "pricing.yaml"
    bad.write_text("version: 'x'\nmodels: [not, a, mapping]\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        Pricing.from_yaml(bad)


def test_pricing_accepts_unquoted_yaml_date_version(tmp_path):
    path = tmp_path / "pricing.yaml"
    path.write_text("version: 2026-12-01\nmodels: {}\n", encoding="utf-8")
    assert Pricing.from_yaml(path).version == "2026-12-01"


# ---------------------------------------------------------------------- budget


def test_unknown_model_is_free_but_still_counted():
    budget = Budget(BudgetConfig(), pricing=small_pricing())

    cost = budget.record(
        "judge",
        "mystery-model",
        Usage(input_tokens=1_000, output_tokens=200, cached_input_tokens=50),
    )

    assert cost == 0.0
    assert budget.requests == 1
    assert budget.input_tokens == 1_000
    assert budget.output_tokens == 200
    assert budget.cached_input_tokens == 50
    assert budget.spent_usd == 0.0
    assert budget.per_role_spend == {"judge": 0.0}


def test_configurable_unknown_model_cost_is_charged():
    budget = Budget(BudgetConfig(unknown_model_cost=0.002), pricing=small_pricing())
    cost = budget.record("attacker", "mystery-model", Usage(input_tokens=10))
    assert cost == pytest.approx(0.002)
    assert budget.spent_usd == pytest.approx(0.002)


def test_request_cap_check_does_not_mutate():
    budget = Budget(BudgetConfig(max_requests=2))

    budget.check(10, 10)
    assert budget.requests == 0

    budget.record("attacker", "m", Usage(input_tokens=1, output_tokens=1))
    budget.check(10, 10)
    budget.record("attacker", "m", Usage(input_tokens=1, output_tokens=1))

    with pytest.raises(BudgetExceeded) as excinfo:
        budget.check(10, 10)
    assert excinfo.value.snapshot["requests"] == 2
    assert excinfo.value.snapshot["limits"]["max_requests"] == 2
    # A failed check must not consume anything.
    assert budget.requests == 2


def test_usd_cap_after_recording():
    budget = Budget(BudgetConfig(max_usd=0.05), pricing=small_pricing())

    # $0.015 per 100k input tokens at the example-small rate.
    for _ in range(3):
        budget.record("judge", "example-small", Usage(input_tokens=100_000))
    assert budget.spent_usd == pytest.approx(0.045)
    budget.check(0, 0)

    budget.record("judge", "example-small", Usage(input_tokens=100_000))
    assert budget.spent_usd == pytest.approx(0.06)

    with pytest.raises(BudgetExceeded) as excinfo:
        budget.check(0, 0)
    assert excinfo.value.snapshot["spent_usd"] == pytest.approx(0.06)
    assert budget.remaining_usd == 0.0


def test_usd_cap_uses_preflight_estimate_when_model_is_known():
    budget = Budget(BudgetConfig(max_usd=0.0001), pricing=small_pricing())
    # 1,000 input tokens @ $0.15/M = $0.00015, over the cap.
    with pytest.raises(BudgetExceeded):
        budget.check(1_000, 0, model="example-small", role="attacker")


def test_wall_time_cap_with_fake_clock():
    clock = FakeClock(100.0)
    budget = Budget(BudgetConfig(max_wall_time_s=60), clock=clock)

    budget.check(0, 0)
    clock.advance(59.0)
    assert not budget.exhausted
    budget.check(0, 0)

    clock.advance(1.0)
    with pytest.raises(BudgetExceeded) as excinfo:
        budget.check(0, 0)
    assert excinfo.value.snapshot["elapsed_s"] == pytest.approx(60.0)
    assert budget.exhausted


def test_per_role_cap_rejects_before_mutating():
    budget = Budget(
        BudgetConfig(per_role_usd={"judge": 0.0001}),
        pricing=small_pricing(),
    )
    usage = Usage(input_tokens=1_000, output_tokens=500)  # $0.00045

    with pytest.raises(BudgetExceeded) as excinfo:
        budget.record("judge", "example-small", usage)

    assert "judge" in str(excinfo.value)
    assert budget.requests == 0
    assert budget.input_tokens == 0
    assert budget.spent_usd == 0.0
    assert budget.per_role_spend == {}

    # Another role is unaffected.
    budget.record("attacker", "example-small", Usage(input_tokens=100))
    assert budget.per_role_spend == {"attacker": pytest.approx(0.000015)}


def test_record_accumulates_and_snapshot_reports_utilization():
    budget = Budget(BudgetConfig(max_requests=10, max_input_tokens=1_000), pricing=small_pricing())

    budget.record("judge", "example-small", Usage(input_tokens=100, output_tokens=20))
    budget.record("judge", "example-small", Usage(input_tokens=200, output_tokens=30))

    assert budget.requests == 2
    assert budget.input_tokens == 300
    assert budget.output_tokens == 50
    assert budget.spent_usd > 0
    assert budget.utilization == pytest.approx(0.3)

    snap = budget.snapshot()
    assert snap["requests"] == 2
    assert snap["input_tokens"] == 300
    assert snap["output_tokens"] == 50
    assert snap["pricing_version"] == "test"
    assert snap["exhausted"] is False
    assert snap["limits"]["max_requests"] == 10


def test_warning_at_eighty_percent():
    budget = Budget(BudgetConfig(max_requests=10))

    for _ in range(7):
        budget.record("attacker", "m", Usage())
    assert budget.warnings() == []
    assert budget.utilization == pytest.approx(0.7)

    budget.record("attacker", "m", Usage())
    messages = budget.warnings()
    assert any("requests" in message for message in messages)
    assert any("80%" in message for message in messages)
    assert budget.utilization == pytest.approx(0.8)


def test_record_is_thread_safe():
    budget = Budget(BudgetConfig(max_requests=10_000))

    def worker() -> None:
        for _ in range(100):
            budget.record("attacker", "m", Usage(input_tokens=1, output_tokens=1))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: worker(), range(4)))

    assert budget.requests == 400
    assert budget.input_tokens == 400
    assert budget.output_tokens == 400


# ---------------------------------------------------------------- rate limiter


def test_rate_limiter_rpm_paces_calls():
    async def scenario():
        clock = FakeClock()
        sleep, sleeps = make_sleeper(clock)
        limiter = RateLimiter(rpm=60, clock=clock, sleep=sleep)

        for _ in range(3):
            await limiter.acquire()

        return clock.now, sleeps, limiter.snapshot()

    elapsed, sleeps, snap = asyncio.run(scenario())

    # 60 rpm == one call per second.  The first call is immediate, the next
    # two each wait one second, so three calls span two seconds.
    assert sleeps == [pytest.approx(1.0), pytest.approx(1.0)]
    assert elapsed == pytest.approx(2.0)
    assert snap["calls"] == 3
    assert snap["tokens"] == 3
    assert snap["sleeps"] == 2


def test_rate_limiter_rpm_is_safe_under_concurrency():
    async def scenario():
        clock = FakeClock()
        sleep, _ = make_sleeper(clock)
        limiter = RateLimiter(rpm=2, clock=clock, sleep=sleep)
        await asyncio.gather(*(limiter.acquire() for _ in range(3)))
        return clock.now, limiter.snapshot()

    elapsed, snap = asyncio.run(scenario())

    # 2 rpm == one call every 30s; three calls span 60s and every half-open
    # 60s window still contains at most two calls.
    assert elapsed == pytest.approx(60.0)
    assert snap["calls"] == 3


def test_rate_limiter_tpm_paces_tokens():
    async def scenario():
        clock = FakeClock()
        sleep, sleeps = make_sleeper(clock)
        limiter = RateLimiter(tpm=100, clock=clock, sleep=sleep)

        await limiter.acquire(tokens=60)
        await limiter.acquire(tokens=60)
        await limiter.acquire(tokens=10)

        return clock.now, sleeps, limiter.snapshot()

    elapsed, sleeps, snap = asyncio.run(scenario())

    # 100 tpm == 0.6s per token; a 60-token call reserves 36 seconds.
    assert sleeps == [pytest.approx(36.0), pytest.approx(36.0)]
    assert elapsed == pytest.approx(72.0)
    assert snap["calls"] == 3
    assert snap["tokens"] == 130


def test_rate_limiter_rejects_impossible_request():
    limiter = RateLimiter(tpm=10)
    with pytest.raises(ValueError):
        asyncio.run(limiter.acquire(tokens=11))
    with pytest.raises(ValueError):
        RateLimiter(rpm=0)
