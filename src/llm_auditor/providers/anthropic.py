"""Anthropic Messages API adapter."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
from pydantic import BaseModel

from llm_auditor.errors import ProviderError, RefusalError
from llm_auditor.models import Capabilities, LLMResponse, Message, Tool, ToolCall, Usage
from llm_auditor.providers.base import (
    BaseProvider,
    ProviderConfig,
    parse_structured,
    strict_json_schema,
)

__all__ = ["AnthropicProvider"]

ANTHROPIC_VERSION = "2023-06-01"


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _safe_headers(response: httpx.Response) -> dict[str, str]:
    """Return only non-secret diagnostic headers."""
    kept: dict[str, str] = {}
    for key, value in response.headers.items():
        lower = key.lower()
        if lower == "x-request-id" or lower == "retry-after" or lower.startswith("x-ratelimit-"):
            kept[lower] = value
    return kept


def _schema_instruction(schema: type[BaseModel]) -> str:
    return (
        "Respond with a single JSON object and nothing else. It must validate "
        "against this JSON Schema:\n"
        f"{json.dumps(strict_json_schema(schema), separators=(',', ':'))}"
    )


def _message_payload(
    messages: list[Message], system: str | None
) -> tuple[str | None, list[dict[str, Any]]]:
    system_parts: list[str] = [system] if system else []
    payload: list[dict[str, Any]] = []
    for message in messages:
        if message.role == "system":
            if message.content:
                system_parts.append(message.content)
            continue
        role = message.role if message.role in {"user", "assistant"} else "user"
        payload.append({"role": role, "content": message.content})
    merged = "\n\n".join(part for part in system_parts if part)
    return (merged or None), payload


class AnthropicProvider(BaseProvider):
    """Adapter for ``POST {base_url}/v1/messages``."""

    kind = "anthropic"

    def __init__(self, config: ProviderConfig, **kwargs: Any) -> None:
        super().__init__(config, **kwargs)
        self._capabilities = Capabilities(
            json_schema=config.json_schema is not False,
            json_mode=False,
            tools=config.tools is not False,
            streaming=True,
            seed=False,
            tokenizer="anthropic",
            supports_cache=True,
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
        await self._pre_call(messages, system)

        system_text, message_payload = _message_payload(messages, system)
        body: dict[str, Any] = {
            "model": self.config.model,
            "max_tokens": (
                max_output_tokens
                if max_output_tokens is not None
                else self.config.max_output_tokens
            ),
            "messages": message_payload,
            "temperature": (temperature if temperature is not None else self.config.temperature),
        }

        if schema is not None:
            if self.config.json_schema is not False:
                body["output_config"] = {
                    "format": {
                        "type": "json_schema",
                        "schema": strict_json_schema(schema),
                    }
                }
            else:
                instruction = _schema_instruction(schema)
                system_text = f"{system_text}\n\n{instruction}" if system_text else instruction

        if system_text:
            body["system"] = system_text

        if tools:
            body["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters or {"type": "object", "properties": {}},
                }
                for tool in tools
            ]

        headers = self._base_headers()
        headers["x-api-key"] = self._api_key
        headers["anthropic-version"] = ANTHROPIC_VERSION

        started = time.monotonic()
        data, response = await self._request_json(
            "POST",
            f"{self.config.base_url}/v1/messages",
            headers=headers,
            json_body=body,
        )
        latency_ms = int((time.monotonic() - started) * 1000)

        stop_reason = data.get("stop_reason") or "end_turn"
        if stop_reason == "refusal":
            raise RefusalError(
                f"{self.provider_name} refused the request",
                status=response.status_code,
                provider=self.provider_name,
                model=self.config.model,
            )

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in data.get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                text_parts.append(block["text"])
            elif block.get("type") == "tool_use":
                arguments = block.get("input")
                tool_calls.append(
                    ToolCall(
                        id=block.get("id"),
                        name=str(block.get("name") or ""),
                        arguments=arguments if isinstance(arguments, dict) else {},
                    )
                )

        text = "".join(text_parts)
        if not text and not tool_calls:
            raise ProviderError(
                f"{self.provider_name} returned no content blocks",
                status=response.status_code,
                provider=self.provider_name,
                model=self.config.model,
            )

        parsed = parse_structured(text, schema) if schema is not None else None

        raw_usage = _as_dict(data.get("usage"))
        usage = Usage(
            input_tokens=_as_int(raw_usage.get("input_tokens")),
            output_tokens=_as_int(raw_usage.get("output_tokens")),
            cached_input_tokens=_as_int(raw_usage.get("cache_read_input_tokens")),
        )
        self._post_call(usage)

        return LLMResponse(
            text=text,
            parsed=parsed,
            model=str(data.get("model") or self.config.model),
            provider=self.provider_name,
            usage=usage,
            finish_reason=str(stop_reason),
            latency_ms=latency_ms,
            request_id=response.headers.get("request-id") or response.headers.get("x-request-id"),
            headers=_safe_headers(response),
            tool_calls=tool_calls,
        )
