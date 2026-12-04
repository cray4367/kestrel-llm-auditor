"""Deterministic in-process provider used for tests and dry runs."""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel

from llm_auditor.errors import SchemaError
from llm_auditor.models import Capabilities, LLMResponse, Message, Tool, Usage
from llm_auditor.providers.base import BaseProvider, ProviderConfig, parse_structured

__all__ = ["MockProvider"]


class MockProvider(BaseProvider):
    """A no-network provider that cycles through canned responses.

    ``responses`` may be supplied directly or through ``config.extra["responses"]``.
    When omitted, the deterministic default ``"mock response"`` is returned.
    """

    kind = "mock"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        responses: list[str] | None = None,
        role: str = "mock",
        **kwargs: Any,
    ) -> None:
        super().__init__(config, role=role, **kwargs)
        self._responses: list[str] = list(responses) if responses is not None else ["mock response"]
        if not self._responses:
            self._responses = ["ok"]
        self._index = 0
        self._capabilities = Capabilities(
            json_schema=True,
            json_mode=True,
            tools=True,
            streaming=True,
            seed=True,
            system_prompt=True,
            supports_cache=True,
            tokenizer="mock",
        )

    async def complete(
        self,
        messages: list[Message],
        *,
        system: str | None = None,
        tools: list[Tool] | None = None,
        schema: type[BaseModel] | None = None,
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        seed: int | None = None,
    ) -> LLMResponse:
        _ = (tools, max_output_tokens, temperature, seed)
        started = time.monotonic()
        estimate = await self._pre_call(messages, system)

        text = self._responses[self._index % len(self._responses)]
        self._index += 1

        parsed = None
        if schema is not None:
            try:
                parsed = parse_structured(text, schema)
            except SchemaError:
                parsed = None

        # ``estimate`` is already a token count (roughly len(prompt) // 4).
        usage = Usage(
            input_tokens=estimate,
            output_tokens=max(0, len(text) // 4),
        )
        self._post_call(usage)

        return LLMResponse(
            text=text,
            parsed=parsed,
            model="mock-1",
            provider=self.provider_name,
            usage=usage,
            finish_reason="stop",
            latency_ms=int((time.monotonic() - started) * 1000),
        )
