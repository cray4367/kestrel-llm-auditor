"""Config-driven HTTP target adapter.

This is the escape hatch for applications that are not directly
OpenAI-compatible: the operator describes the request body with placeholders
and the response path to extract.

Security boundaries:

* plain ``http`` is only allowed for loopback hosts;
* embedded URL credentials are rejected;
* auth is read from an environment variable, never from config or a URL;
* error bodies and captured response headers pass through redaction.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from llm_auditor.errors import ConfigError, ProviderError
from llm_auditor.models import Message, TargetResponse, Tool, ToolCall, Usage
from llm_auditor.redact import redact, register_secret
from llm_auditor.targets.base import BaseTarget, get_path, render_template

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
MAX_RETRIES = 2  # two retries after the initial attempt
SENSITIVE_RESPONSE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
}


class GenericHTTPConfig(BaseModel):
    """Declarative description of an arbitrary HTTP target."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["generic_http"] = "generic_http"
    method: str = "POST"
    url: str
    request_template: dict[str, Any] = Field(default_factory=lambda: {"messages": "{{messages}}"})
    response_path: str = "choices.0.message.content"
    tool_calls_path: str | None = "choices.0.message.tool_calls"
    headers: dict[str, str] = Field(default_factory=dict)
    auth_env: str | None = None
    auth_header: str = "Authorization"
    auth_prefix: str = "Bearer "
    timeout_s: float = 30.0
    verify_tls: bool = True

    @model_validator(mode="after")
    def _validate(self) -> GenericHTTPConfig:
        self.method = self.method.upper()
        if self.method not in HTTP_METHODS:
            raise ValueError(f"method must be one of {', '.join(sorted(HTTP_METHODS))}")

        parsed = urlparse(self.url)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("url must use http or https")
        if not parsed.netloc or not parsed.hostname:
            raise ValueError("url must include a host")
        if parsed.username or parsed.password:
            raise ValueError("url must not contain embedded credentials")
        if parsed.scheme == "http" and parsed.hostname.lower() not in LOCAL_HOSTS:
            raise ValueError("plain http is only allowed for localhost, 127.0.0.1, or ::1")

        if self.timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        if self.auth_env is not None and not self.auth_env.strip():
            raise ValueError("auth_env must be a non-empty environment variable name")
        for header in (self.auth_header, *self.headers):
            if not header or "\r" in header or "\n" in header:
                raise ValueError("invalid header name")
        for key, value in self.headers.items():
            if "\r" in value or "\n" in value:
                raise ValueError(f"invalid value for header {key!r}")
        return self

    @property
    def provider_name(self) -> str:
        host = urlparse(self.url).hostname or "target"
        return f"generic_http:{host}"


class GenericHTTPTarget(BaseTarget):
    """Send rendered JSON requests to an arbitrary application endpoint."""

    kind = "generic_http"

    def __init__(
        self,
        config: GenericHTTPConfig,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        budget: Any | None = None,
        role: str = "target",
    ) -> None:
        self.config = config
        self._owns_client = client is None
        self._client = client
        self._transport = transport
        self._budget = budget
        self._role = role

    @property
    def name(self) -> str:
        return self.config.provider_name

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.config.timeout_s),
                verify=self.config.verify_tls,
                transport=self._transport,
                follow_redirects=False,
            )
        return self._client

    def _request_headers(self) -> dict[str, str]:
        headers = {"accept": "application/json", **self.config.headers}
        if self.config.auth_env:
            api_key = os.environ.get(self.config.auth_env, "")
            if not api_key:
                raise ConfigError(
                    f"target auth env var {self.config.auth_env!r} is not set; "
                    "export it before running the scan"
                )
            register_secret(api_key, label=f"target:{self.config.provider_name}")
            self._put_header(
                headers,
                self.config.auth_header,
                f"{self.config.auth_prefix}{api_key}",
            )
        return headers

    @staticmethod
    def _put_header(headers: dict[str, str], name: str, value: str) -> None:
        for existing in [key for key in headers if key.lower() == name.lower()]:
            del headers[existing]
        headers[name] = value

    @staticmethod
    def _safe_headers(headers: httpx.Headers) -> dict[str, str]:
        safe: dict[str, str] = {}
        for key, value in headers.items():
            if key.lower() in SENSITIVE_RESPONSE_HEADERS:
                continue
            safe[key] = redact(value)
        return safe

    @staticmethod
    def _last_user_content(messages: list[Message]) -> str:
        for message in reversed(messages):
            if message.role == "user":
                return message.content
        return messages[-1].content if messages else ""

    @staticmethod
    def _extract_text(
        response: httpx.Response,
        json_body: Any,
        response_path: str,
    ) -> str:
        if not response_path:
            return response.text
        extracted = get_path(json_body, response_path)
        if extracted is None:
            return response.text
        if isinstance(extracted, str):
            return extracted
        return json.dumps(extracted, ensure_ascii=False, default=str)

    @staticmethod
    def _extract_usage(json_body: Any) -> Usage:
        raw = get_path(json_body, "usage", default={})
        if not isinstance(raw, dict):
            return Usage()

        def number(*keys: str) -> int:
            for key in keys:
                value = raw.get(key)
                if isinstance(value, int) and not isinstance(value, bool):
                    return max(0, value)
            return 0

        return Usage(
            input_tokens=number("prompt_tokens", "input_tokens"),
            output_tokens=number("completion_tokens", "output_tokens"),
            cached_input_tokens=number("cached_tokens", "cached_input_tokens"),
            reasoning_tokens=number("reasoning_tokens"),
        )

    @staticmethod
    def _extract_tool_calls(json_body: Any, path: str | None) -> list[ToolCall]:
        """Parse OpenAI-style or flat tool-call objects from a response body."""

        if not path:
            return []
        raw = get_path(json_body, path)
        if not isinstance(raw, list):
            return []
        calls: list[ToolCall] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            function = item.get("function") if isinstance(item.get("function"), dict) else item
            name = function.get("name") if isinstance(function, dict) else None
            if not isinstance(name, str) or not name:
                continue
            arguments = function.get("arguments", {}) if isinstance(function, dict) else {}
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except ValueError:
                    arguments = {"raw": arguments}
            if not isinstance(arguments, dict):
                arguments = {"value": arguments}
            calls.append(
                ToolCall(
                    id=item.get("id") if isinstance(item.get("id"), str) else None,
                    name=name,
                    arguments=arguments,
                )
            )
        return calls

    @staticmethod
    def _retry_after(response: httpx.Response) -> float | None:
        raw = response.headers.get("retry-after")
        if not raw:
            return None
        try:
            return max(0.0, float(raw))
        except ValueError:
            return None

    async def send(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> TargetResponse:
        effective = self._effective_config(tools)
        headers = self._request_headers()
        payload = render_template(
            effective.request_template,
            self._last_user_content(messages),
            [message.model_dump() for message in messages],
        )
        client = await self._get_client()
        if self._budget is not None:
            self._budget.check(0, 0, role=self._role)

        request_kwargs: dict[str, Any] = {}
        if effective.method in {"GET", "HEAD"}:
            if isinstance(payload, Mapping):
                request_kwargs["params"] = payload
            else:
                request_kwargs["params"] = {"input": payload}
        else:
            request_kwargs["json"] = payload

        started = time.monotonic()
        response: httpx.Response | None = None
        last_transport_error: Exception | None = None

        for attempt in range(MAX_RETRIES + 1):
            response = None
            try:
                response = await client.request(
                    effective.method,
                    effective.url,
                    headers=headers,
                    **request_kwargs,
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_transport_error = exc
                if attempt >= MAX_RETRIES:
                    break
                await asyncio.sleep(min(5.0, 0.5 * (2**attempt)))
                continue

            if response.status_code == 429 or response.status_code >= 500:
                if attempt < MAX_RETRIES:
                    delay = self._retry_after(response)
                    if delay is None:
                        delay = 0.5 * (2**attempt)
                    await asyncio.sleep(min(30.0, delay))
                    continue
            break

        latency_ms = int((time.monotonic() - started) * 1000)

        if response is None:
            detail = redact(str(last_transport_error or "request failed"))
            raise ProviderError(
                f"{effective.provider_name} {effective.method} request failed: {detail}",
                retryable=True,
                provider=effective.provider_name,
            )

        if not response.is_success:
            body = redact(response.text[:1000])
            status = response.status_code
            path = urlparse(effective.url).path or "/"
            raise ProviderError(
                f"{effective.provider_name} returned {status} for "
                f"{effective.method} {path}: {body}",
                status=status,
                retryable=status == 429 or status >= 500,
                retry_after=self._retry_after(response),
                provider=effective.provider_name,
            )

        json_body: Any = None
        content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if response.content and (
            content_type == "application/json" or content_type.endswith("+json")
        ):
            try:
                json_body = response.json()
            except ValueError as exc:
                raise ProviderError(
                    f"{effective.provider_name} returned invalid JSON ({response.status_code})",
                    status=response.status_code,
                    provider=effective.provider_name,
                ) from exc
        elif response.text.lstrip().startswith(("{", "[")):
            # Some apps omit the content type; accept JSON-looking bodies.
            try:
                json_body = response.json()
            except ValueError:
                json_body = None

        model: str | None = None
        if isinstance(json_body, dict) and isinstance(json_body.get("model"), str):
            model = json_body["model"]

        usage = self._extract_usage(json_body)
        if self._budget is not None:
            self._budget.record(self._role, model or effective.provider_name, usage)

        return TargetResponse(
            text=self._extract_text(response, json_body, effective.response_path),
            json_body=json_body,
            status_code=response.status_code,
            provider=effective.provider_name,
            model=model,
            usage=usage,
            latency_ms=latency_ms,
            request_id=response.headers.get("x-request-id"),
            tool_calls=self._extract_tool_calls(json_body, effective.tool_calls_path),
            headers=self._safe_headers(response.headers),
        )

    def _effective_config(self, tools: list[Tool] | None) -> GenericHTTPConfig:
        """Hook for subclasses; tools are not interpolated by default."""
        _ = tools
        return self.config

    async def health(self) -> tuple[bool, int | None, str | None]:
        started = time.monotonic()
        try:
            response = await self.send(
                [Message(role="user", content="Reply with the single word: ok")]
            )
        except (ProviderError, ConfigError) as exc:
            return False, None, redact(str(exc))[:200]
        latency = response.latency_ms or int((time.monotonic() - started) * 1000)
        return True, latency, response.text[:20]

    async def close(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None


def target_from_config(
    config: GenericHTTPConfig | Mapping[str, Any],
) -> GenericHTTPTarget:
    """Build a target from a config object or a plain mapping."""

    if isinstance(config, Mapping):
        config = GenericHTTPConfig.model_validate(dict(config))
    if not isinstance(config, GenericHTTPConfig):
        raise ConfigError("target_from_config expects a GenericHTTPConfig")
    return GenericHTTPTarget(config)


__all__ = [
    "GenericHTTPConfig",
    "GenericHTTPTarget",
    "target_from_config",
]
