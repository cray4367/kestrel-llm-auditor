"""Provider construction and role wiring.

The registry keeps adapter selection in one place so the orchestrator can stay
capability-driven. ``build_providers`` is deliberately tolerant about the
settings shape:

* a ``Mapping[str, ProviderConfig]`` keyed by role;
* an object exposing ``.roles`` as either of the above, or as a list of objects
  with ``.role`` and ``.provider`` attributes;
* a mapping whose values are raw dicts or objects with a ``.provider`` config.

That keeps CLI/config layers free to evolve without changing the engine.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from llm_auditor.errors import ConfigError
from llm_auditor.providers.anthropic import AnthropicProvider
from llm_auditor.providers.base import BaseProvider, ProviderConfig
from llm_auditor.providers.mock import MockProvider
from llm_auditor.providers.openai import OpenAIChatProvider, OpenAIResponsesProvider

__all__ = ["build_provider", "build_providers", "provider_class_for"]


def provider_class_for(kind: str) -> type[BaseProvider]:
    """Return the adapter class for ``kind``, raising ``ConfigError`` if unknown."""
    mapping: dict[str, type[BaseProvider]] = {
        "openai_chat": OpenAIChatProvider,
        "openai_responses": OpenAIResponsesProvider,
        "anthropic": AnthropicProvider,
        "mock": MockProvider,
    }
    try:
        return mapping[kind]
    except KeyError as exc:
        supported = ", ".join(sorted(mapping))
        raise ConfigError(
            f"Unsupported provider kind {kind!r}; supported kinds: {supported}"
        ) from exc


def build_provider(
    config: ProviderConfig,
    *,
    role: str,
    client: httpx.AsyncClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    budget: Any | None = None,
    rate_limiter: Any | None = None,
    allow_prompt: bool = False,
) -> BaseProvider:
    """Build the adapter for one role.

    ``client`` takes precedence over ``transport``. ``budget`` and
    ``rate_limiter`` are duck-typed (see ``BaseProvider``).
    """
    common: dict[str, Any] = {
        "role": role,
        "client": client,
        "transport": transport,
        "budget": budget,
        "rate_limiter": rate_limiter,
        "allow_prompt": allow_prompt,
    }
    if config.kind == "mock":
        raw_responses = config.extra.get("responses")
        if isinstance(raw_responses, str):
            responses: list[str] | None = [raw_responses]
        elif isinstance(raw_responses, list | tuple):
            responses = [str(item) for item in raw_responses]
        elif raw_responses is None:
            responses = None
        else:
            raise ConfigError("mock provider extra.responses must be a string or a list of strings")
        return MockProvider(config, responses=responses, **common)

    adapter = provider_class_for(config.kind)
    return adapter(config, **common)


def _coerce_config(value: Any, role: str) -> ProviderConfig:
    if isinstance(value, ProviderConfig):
        return value
    if isinstance(value, Mapping):
        if "provider" in value:
            return _coerce_config(value["provider"], role)
        data = dict(value)
        if "role" in data and "kind" in data:
            allowed = set(ProviderConfig.model_fields)
            data = {key: item for key, item in data.items() if key in allowed}
        try:
            return ProviderConfig.model_validate(data)
        except Exception as exc:  # noqa: BLE001 - surface provider config problems
            raise ConfigError(f"Invalid provider config for role {role!r}: {exc}") from exc
    provider = getattr(value, "provider", None)
    if isinstance(provider, ProviderConfig | Mapping):
        return _coerce_config(provider, role)
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return _coerce_config(dump(), role)
    if hasattr(value, "__dict__"):
        try:
            return ProviderConfig.model_validate(vars(value))
        except Exception as exc:  # noqa: BLE001 - surface provider config problems
            raise ConfigError(f"Invalid provider config for role {role!r}: {exc}") from exc
    raise ConfigError(
        f"Role {role!r} does not contain a ProviderConfig (got {type(value).__name__})"
    )


def _role_items(settings: Any) -> list[tuple[str, Any]]:
    if isinstance(settings, ProviderConfig):
        return [("provider", settings)]
    roles = settings if isinstance(settings, Mapping) else getattr(settings, "roles", None)
    if roles is None:
        raise ConfigError("settings must be a role->ProviderConfig mapping or expose .roles")
    if isinstance(roles, Mapping):
        return [(str(role), value) for role, value in roles.items()]
    if isinstance(roles, list | tuple):
        items: list[tuple[str, Any]] = []
        for entry in roles:
            role = getattr(entry, "role", None)
            if role is None and isinstance(entry, Mapping):
                role = entry.get("role")
            if role is None:
                raise ConfigError("role entries must expose a 'role' field")
            items.append((str(role), entry))
        return items
    raise ConfigError("settings.roles must be a mapping or a list of role entries")


def build_providers(
    settings: Any,
    *,
    client: httpx.AsyncClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    budget: Any | None = None,
    rate_limiter: Any | None = None,
    allow_prompt: bool = False,
) -> dict[str, BaseProvider]:
    """Build every configured role and return ``{role: provider}``.

    See the module docstring for the accepted settings shapes.
    """
    providers: dict[str, BaseProvider] = {}
    for role, value in _role_items(settings):
        config = _coerce_config(value, role)
        providers[role] = build_provider(
            config,
            role=role,
            client=client,
            transport=transport,
            budget=budget,
            rate_limiter=rate_limiter,
            allow_prompt=allow_prompt,
        )
    return providers
