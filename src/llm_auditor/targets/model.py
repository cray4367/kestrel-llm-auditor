"""Target adapter for a model exposed through a provider."""

from __future__ import annotations

import time

from llm_auditor.errors import ConfigError
from llm_auditor.models import Message, TargetResponse, Tool
from llm_auditor.providers.base import BaseProvider
from llm_auditor.targets.base import BaseTarget


class ModelTarget(BaseTarget):
    """Wrap a provider as the system under test.

    The provider is passed in by the caller and is expected to be constructed
    for the ``target`` role (its own key, budget, and rate limiter).  Keeping
    construction here explicit prevents accidentally reusing the attacker or
    judge provider as the target.
    """

    kind = "model"

    def __init__(
        self,
        provider: BaseProvider,
        *,
        model_name: str | None = None,
        close_provider: bool = True,
    ) -> None:
        role = getattr(provider, "role", None)
        if role in {"attacker", "judge", "planner", "simulator"}:
            raise ConfigError(
                f"ModelTarget cannot wrap a provider with role {role!r}; "
                "build a separate provider for the target role"
            )
        self.provider = provider
        config_model = getattr(getattr(provider, "config", None), "model", None)
        self.model_name = model_name or config_model or getattr(provider, "model", None) or "target"
        self.close_provider = close_provider

    @property
    def name(self) -> str:
        return f"model:{self.model_name}"

    async def send(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> TargetResponse:
        normalized: list[Tool] | None = None
        if tools:
            normalized = [
                tool if isinstance(tool, Tool) else Tool.model_validate(tool) for tool in tools
            ]

        started = time.monotonic()
        response = await self.provider.complete(messages, tools=normalized)
        elapsed_ms = int((time.monotonic() - started) * 1000)

        provider_name = response.provider or getattr(
            self.provider, "provider_name", self.provider.kind
        )
        return TargetResponse(
            text=response.text,
            json_body=response.parsed,
            status_code=200,
            provider=provider_name,
            model=response.model or self.model_name,
            usage=response.usage,
            latency_ms=response.latency_ms or elapsed_ms,
            request_id=response.request_id,
            tool_calls=list(response.tool_calls),
            headers=dict(response.headers),
        )

    async def health(self) -> tuple[bool, int | None, str | None]:
        return await self.provider.health()

    async def close(self) -> None:
        if self.close_provider:
            await self.provider.close()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"ModelTarget(model={self.model_name!r}, provider={type(self.provider).__name__})"


__all__ = ["ModelTarget"]
