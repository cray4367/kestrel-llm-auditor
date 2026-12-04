"""Provider contract, configuration, key resolution, and strict schemas."""

from __future__ import annotations

import asyncio
import getpass
import json
import logging
import os
import sys
import time
from abc import ABC, abstractmethod
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from llm_auditor.errors import (
    AuthError,
    CapabilityError,
    ConfigError,
    ProviderError,
    RateLimitError,
    RefusalError,
    SchemaError,
)
from llm_auditor.models import Capabilities, LLMResponse, Message, Tool, Usage
from llm_auditor.redact import key_fingerprint, redact, register_secret

log = logging.getLogger(__name__)

ProviderKind = Literal[
    "openai_chat",
    "openai_responses",
    "anthropic",
    "gemini_openai",
    "ollama",
    "mock",
]

DEFAULT_KEY_ENV: dict[str, str | None] = {
    "openai_chat": "OPENAI_API_KEY",
    "openai_responses": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini_openai": "GEMINI_API_KEY",
    "ollama": None,
    "mock": None,
}

DEFAULT_BASE_URL: dict[str, str | None] = {
    "openai_chat": "https://api.openai.com/v1",
    "openai_responses": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini_openai": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://127.0.0.1:11434",
    "mock": None,
}

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}

ModelT = TypeVar("ModelT", bound=BaseModel)


def is_local_url(url: str | None) -> bool:
    if not url:
        return False
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS


class ProviderConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: ProviderKind
    model: str = ""
    base_url: str | None = None
    api_key_env: str | None = None
    api_key_keyring: str | None = None
    temperature: float = 0.0
    max_output_tokens: int = 1024
    samples: int = 1
    rpm: int | None = None
    tpm: int | None = None
    timeout_s: float = 120.0
    connect_timeout_s: float = 10.0
    max_retries: int = 4
    headers: dict[str, str] = Field(default_factory=dict)
    extra: dict[str, Any] = Field(default_factory=dict)
    # Declared capabilities. Adapters may refine these at health-check time.
    json_schema: bool | None = None
    json_mode: bool | None = None
    tools: bool | None = None

    @model_validator(mode="after")
    def _defaults_and_safety(self) -> ProviderConfig:
        if not self.model:
            if self.kind == "mock":
                self.model = "mock-1"
            else:
                raise ValueError("provider.model is required")
        if self.base_url is None:
            self.base_url = DEFAULT_BASE_URL.get(self.kind)
        if self.base_url:
            parsed = urlparse(self.base_url)
            if parsed.username or parsed.password:
                raise ValueError("base_url must not contain embedded credentials")
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("base_url must be http(s)")
            if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
                raise ValueError("plain http is only allowed for localhost")
            self.base_url = self.base_url.rstrip("/")
        if self.api_key_env is None:
            self.api_key_env = DEFAULT_KEY_ENV.get(self.kind)
        return self

    @property
    def key_env_name(self) -> str | None:
        return self.api_key_env


def resolve_api_key(
    config: ProviderConfig,
    *,
    allow_prompt: bool = False,
    keyring_username: str | None = None,
) -> str:
    """Resolve a key from keyring, env, or an interactive prompt. Never logs it."""
    if config.kind in {"mock", "ollama"}:
        return ""

    username = keyring_username or config.api_key_keyring or config.api_key_env or config.kind
    try:  # optional dependency
        import keyring  # type: ignore

        stored = keyring.get_password("llm-audit", username)
        if stored:
            return stored
    except Exception:  # noqa: BLE001 - keyring is optional and platform-dependent
        pass

    env_name = config.api_key_env
    if env_name:
        value = os.environ.get(env_name)
        if value:
            return value

    if allow_prompt and sys.stdin.isatty():
        value = getpass.getpass(f"API key for {config.kind}/{config.model} ({env_name}): ")
        if value:
            return value

    hint = f"set {env_name}" if env_name else "configure api_key_env"
    raise ConfigError(
        f"No API key found for {config.kind}/{config.model}. {hint}, "
        "or store it with `llm-audit providers set-key`."
    )


def strict_json_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Return a provider-friendly strict JSON schema for a Pydantic model.

    - every object gets `additionalProperties: false`
    - every property is required (optionality is expressed as anyOf + null)
    - local `$ref`s are inlined where practical
    - cosmetic keys are dropped
    """
    schema = model.model_json_schema()

    defs = schema.pop("$defs", {})

    def resolve(node: Any, seen: frozenset[str] = frozenset()) -> Any:
        if isinstance(node, list):
            return [resolve(item, seen) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            ref = node["$ref"]
            name = ref.rsplit("/", 1)[-1]
            if name in seen:
                return {"type": "object"}
            return resolve(defs.get(name, {}), seen | {name})
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in {"title", "default", "$schema", "examples"}:
                continue
            out[key] = resolve(value, seen)
        if out.get("type") == "object" or "properties" in out:
            props = out.get("properties", {})
            out["additionalProperties"] = False
            out["required"] = list(props.keys())
        return out

    cleaned = resolve(schema)
    if cleaned.get("type") != "object":
        cleaned = {"type": "object", "properties": {"value": cleaned}, "required": ["value"]}
    return cleaned


def parse_structured(text: str, model: type[ModelT]) -> ModelT:
    try:
        return model.model_validate_json(text)
    except Exception as exc:  # noqa: BLE001
        raise SchemaError(f"model output did not match {model.__name__}: {exc}") from exc


class BaseProvider(ABC):
    """Base class for all model providers.

    `budget` and `rate_limiter` are duck-typed to avoid a circular import:
      budget.check(est_input, est_output) / budget.record(role, model, usage)
      rate_limiter.acquire(tokens)
    """

    kind: ProviderKind = "mock"

    def __init__(
        self,
        config: ProviderConfig,
        *,
        role: str = "provider",
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        budget: Any | None = None,
        rate_limiter: Any | None = None,
        allow_prompt: bool = False,
    ) -> None:
        self.config = config
        self.role = role
        self.budget = budget
        self.rate_limiter = rate_limiter
        self._owns_client = client is None
        self._client = client
        self._transport = transport
        self._api_key = resolve_api_key(config, allow_prompt=allow_prompt)
        self.key_id = key_fingerprint(self._api_key)
        if self._api_key:
            register_secret(self._api_key, label=f"{role}:{config.kind}")
        self._capabilities = Capabilities(
            json_schema=bool(config.json_schema),
            json_mode=bool(config.json_mode),
            tools=bool(config.tools),
        )

    @property
    def capabilities(self) -> Capabilities:
        return self._capabilities

    @property
    def provider_name(self) -> str:
        return f"{self.kind}:{urlparse(self.config.base_url or '').hostname or 'local'}"

    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            timeout = httpx.Timeout(self.config.timeout_s, connect=self.config.connect_timeout_s)
            self._client = httpx.AsyncClient(
                timeout=timeout,
                transport=self._transport,
                follow_redirects=False,
            )
        return self._client

    async def close(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    def estimate_tokens(self, messages: list[Message], system: str | None = None) -> int:
        text = (system or "") + "".join(m.content for m in messages)
        return max(1, len(text) // 4)

    async def _pre_call(self, messages: list[Message], system: str | None) -> int:
        estimate = self.estimate_tokens(messages, system)
        if self.rate_limiter is not None:
            await self.rate_limiter.acquire(tokens=max(1, estimate))
        if self.budget is not None:
            self.budget.check(estimate, self.config.max_output_tokens)
        return estimate

    def _post_call(self, usage: Usage) -> None:
        if self.budget is not None:
            self.budget.record(self.role, self.config.model, usage)

    def _base_headers(self) -> dict[str, str]:
        headers = {"content-type": "application/json", "accept": "application/json"}
        headers.update(self.config.headers)
        return headers

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.is_success:
            return
        status = response.status_code
        retry_after: float | None = None
        raw_retry = response.headers.get("retry-after")
        if raw_retry:
            try:
                retry_after = float(raw_retry)
            except ValueError:
                retry_after = None
        body = response.text[:500]
        detail = redact(body)
        if status in (401, 403):
            raise AuthError(
                f"{self.provider_name} authentication failed ({status}): {detail}",
                status=status,
                provider=self.provider_name,
                model=self.config.model,
            )
        if status == 429:
            raise RateLimitError(
                f"{self.provider_name} rate limited: {detail}",
                status=status,
                retryable=True,
                retry_after=retry_after,
                provider=self.provider_name,
                model=self.config.model,
            )
        if status == 400 and ("schema" in body.lower() or "json" in body.lower()):
            raise SchemaError(
                f"{self.provider_name} rejected the schema ({status}): {detail}",
                status=status,
                provider=self.provider_name,
                model=self.config.model,
            )
        raise ProviderError(
            f"{self.provider_name} returned {status}: {detail}",
            status=status,
            retryable=status >= 500,
            provider=self.provider_name,
            model=self.config.model,
        )

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], httpx.Response]:
        last_error: Exception | None = None
        for attempt in range(self.config.max_retries):
            started = time.monotonic()
            try:
                response = await self.client().request(
                    method, url, headers=headers, json=json_body, params=params
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = exc
                if attempt + 1 >= self.config.max_retries:
                    break
                await asyncio.sleep(min(30.0, 2**attempt) + 0.1 * attempt)
                continue

            if response.status_code == 429 or response.status_code >= 500:
                retry_after = response.headers.get("retry-after")
                delay = None
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        delay = None
                if attempt + 1 < self.config.max_retries:
                    await asyncio.sleep(
                        min(60.0, delay if delay is not None else 2**attempt) + 0.1 * attempt
                    )
                    continue

            self._raise_for_status(response)
            try:
                data = response.json()
            except json.JSONDecodeError as exc:
                raise ProviderError(
                    f"{self.provider_name} returned non-JSON ({response.status_code})",
                    status=response.status_code,
                    provider=self.provider_name,
                    model=self.config.model,
                ) from exc
            if not isinstance(data, dict):
                raise ProviderError(
                    f"{self.provider_name} returned unexpected JSON type",
                    status=response.status_code,
                    provider=self.provider_name,
                    model=self.config.model,
                )
            _ = started
            return data, response

        raise ProviderError(
            f"{self.provider_name} request failed after {self.config.max_retries} attempts: "
            f"{redact(str(last_error))}",
            retryable=True,
            provider=self.provider_name,
            model=self.config.model,
        )

    @abstractmethod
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
        """Send a completion request and return a normalized response."""

    async def health(self) -> tuple[bool, int | None, str | None]:
        started = time.monotonic()
        try:
            response = await self.complete(
                [Message(role="user", content="Reply with the single word: ok")],
                max_output_tokens=8,
                temperature=0.0,
            )
            return True, int((time.monotonic() - started) * 1000), response.text[:20]
        except RefusalError:
            return True, int((time.monotonic() - started) * 1000), "reachable (refused)"
        except (ProviderError, ConfigError) as exc:
            return False, None, redact(str(exc))[:200]

    def require(self, capability: str) -> None:
        if not getattr(self.capabilities, capability, False):
            raise CapabilityError(
                f"{self.provider_name} does not support {capability}",
                provider=self.provider_name,
                model=self.config.model,
            )
