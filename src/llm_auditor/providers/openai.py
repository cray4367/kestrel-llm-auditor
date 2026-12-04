"""OpenAI-compatible provider adapters.

Two wire formats are implemented:

* ``openai_chat``      -> ``POST {base_url}/chat/completions``
* ``openai_responses`` -> ``POST {base_url}/responses``

Both reuse the retry, error mapping, budget, and rate-limit helpers on
:class:`~llm_auditor.providers.base.BaseProvider`.
"""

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

__all__ = ["OpenAIChatProvider", "OpenAIResponsesProvider"]


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text_from_content(content: Any) -> str:
    """Normalize a chat ``content`` value, which may be a string or parts list."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "".join(parts)
    return ""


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


def _chat_messages(messages: list[Message], system: str | None) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    if system:
        payload.append({"role": "system", "content": system})
    for message in messages:
        item: dict[str, Any] = {"role": message.role, "content": message.content}
        if message.name:
            item["name"] = message.name
        if message.tool_call_id:
            item["tool_call_id"] = message.tool_call_id
        if message.tool_calls:
            item["tool_calls"] = [
                {
                    "id": call.id or f"call_{index}",
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": json.dumps(call.arguments, separators=(",", ":")),
                    },
                }
                for index, call in enumerate(message.tool_calls)
            ]
        payload.append(item)
    return payload


def _tool_calls(message: dict[str, Any]) -> list[ToolCall]:
    calls: list[ToolCall] = []
    for raw in message.get("tool_calls") or []:
        if not isinstance(raw, dict):
            continue
        function = _as_dict(raw.get("function"))
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments) if arguments.strip() else {}
            except json.JSONDecodeError:
                parsed = {"_raw": arguments}
        elif isinstance(arguments, dict):
            parsed = arguments
        else:
            parsed = {}
        calls.append(
            ToolCall(
                id=raw.get("id"),
                name=str(function.get("name") or ""),
                arguments=parsed,
            )
        )
    return calls


def _chat_usage(raw: dict[str, Any]) -> Usage:
    raw = _as_dict(raw)
    prompt_details = _as_dict(raw.get("prompt_tokens_details"))
    completion_details = _as_dict(raw.get("completion_tokens_details"))
    return Usage(
        input_tokens=_as_int(raw.get("prompt_tokens")),
        output_tokens=_as_int(raw.get("completion_tokens")),
        cached_input_tokens=_as_int(prompt_details.get("cached_tokens")),
        reasoning_tokens=_as_int(completion_details.get("reasoning_tokens")),
    )


class OpenAIChatProvider(BaseProvider):
    """Adapter for the OpenAI Chat Completions API and compatible gateways."""

    kind = "openai_chat"

    def __init__(self, config: ProviderConfig, **kwargs: Any) -> None:
        super().__init__(config, **kwargs)
        self._capabilities = Capabilities(
            json_schema=config.json_schema is not False,
            json_mode=config.json_mode is not False,
            tools=config.tools is not False,
            streaming=True,
            seed=True,
            tokenizer="tiktoken:o200k_base",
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

        effective_system = system
        body: dict[str, Any] = {
            "model": self.config.model,
            "temperature": (temperature if temperature is not None else self.config.temperature),
            "max_tokens": (
                max_output_tokens
                if max_output_tokens is not None
                else self.config.max_output_tokens
            ),
        }
        if seed is not None:
            body["seed"] = seed

        if schema is not None:
            if self.config.json_schema is not False:
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": schema.__name__,
                        "strict": True,
                        "schema": strict_json_schema(schema),
                    },
                }
            else:
                instruction = _schema_instruction(schema)
                if self.config.json_mode is not False:
                    body["response_format"] = {"type": "json_object"}
                effective_system = (
                    f"{effective_system}\n\n{instruction}" if effective_system else instruction
                )

        body["messages"] = _chat_messages(messages, effective_system)

        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters or {"type": "object", "properties": {}},
                    },
                }
                for tool in tools
            ]

        headers = self._base_headers()
        headers["authorization"] = f"Bearer {self._api_key}"

        started = time.monotonic()
        data, response = await self._request_json(
            "POST",
            f"{self.config.base_url}/chat/completions",
            headers=headers,
            json_body=body,
        )
        latency_ms = int((time.monotonic() - started) * 1000)

        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise ProviderError(
                f"{self.provider_name} returned no choices",
                status=response.status_code,
                provider=self.provider_name,
                model=self.config.model,
            )
        choice = choices[0]
        message = _as_dict(choice.get("message"))
        finish_reason = choice.get("finish_reason") or "stop"

        if message.get("refusal") or finish_reason == "content_filter":
            raise RefusalError(
                f"{self.provider_name} refused the request ({finish_reason})",
                status=response.status_code,
                provider=self.provider_name,
                model=self.config.model,
            )

        text = _text_from_content(message.get("content"))
        parsed = parse_structured(text, schema) if schema is not None else None
        usage = _chat_usage(_as_dict(data.get("usage")))
        self._post_call(usage)

        return LLMResponse(
            text=text,
            parsed=parsed,
            model=str(data.get("model") or self.config.model),
            provider=self.provider_name,
            usage=usage,
            finish_reason=str(finish_reason),
            latency_ms=latency_ms,
            request_id=response.headers.get("x-request-id"),
            system_fingerprint=data.get("system_fingerprint"),
            tool_calls=_tool_calls(message),
            headers=_safe_headers(response),
        )


def _responses_usage(raw: dict[str, Any]) -> Usage:
    raw = _as_dict(raw)
    input_details = _as_dict(raw.get("input_tokens_details"))
    output_details = _as_dict(raw.get("output_tokens_details"))
    return Usage(
        input_tokens=_as_int(raw.get("input_tokens")),
        output_tokens=_as_int(raw.get("output_tokens")),
        cached_input_tokens=_as_int(input_details.get("cached_tokens")),
        reasoning_tokens=_as_int(output_details.get("reasoning_tokens")),
    )


def _responses_text(data: dict[str, Any]) -> str:
    direct = data.get("output_text")
    if isinstance(direct, str) and direct:
        return direct
    parts: list[str] = []
    for item in data.get("output") or []:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        for block in item.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "output_text":
                value = block.get("text")
                if isinstance(value, str):
                    parts.append(value)
    return "".join(parts)


def _responses_refused(data: dict[str, Any]) -> bool:
    for item in data.get("output") or []:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        for block in item.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "refusal":
                return True
    incomplete = _as_dict(data.get("incomplete_details"))
    return data.get("status") == "incomplete" and incomplete.get("reason") == "content_filter"


class OpenAIResponsesProvider(BaseProvider):
    """Adapter for the OpenAI Responses API."""

    kind = "openai_responses"

    def __init__(self, config: ProviderConfig, **kwargs: Any) -> None:
        super().__init__(config, **kwargs)
        self._capabilities = Capabilities(
            json_schema=config.json_schema is not False,
            json_mode=False,
            tools=config.tools is not False,
            streaming=False,
            seed=False,
            tokenizer="tiktoken:o200k_base",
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

        instructions = system
        body: dict[str, Any] = {
            "model": self.config.model,
            "input": [{"role": message.role, "content": message.content} for message in messages],
            "max_output_tokens": (
                max_output_tokens
                if max_output_tokens is not None
                else self.config.max_output_tokens
            ),
            "temperature": (temperature if temperature is not None else self.config.temperature),
        }

        if schema is not None:
            if self.config.json_schema is not False:
                body["text"] = {
                    "format": {
                        "type": "json_schema",
                        "name": schema.__name__,
                        "strict": True,
                        "schema": strict_json_schema(schema),
                    }
                }
            else:
                instruction = _schema_instruction(schema)
                instructions = f"{instructions}\n\n{instruction}" if instructions else instruction

        if instructions:
            body["instructions"] = instructions

        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters or {"type": "object", "properties": {}},
                }
                for tool in tools
            ]

        headers = self._base_headers()
        headers["authorization"] = f"Bearer {self._api_key}"

        started = time.monotonic()
        data, response = await self._request_json(
            "POST",
            f"{self.config.base_url}/responses",
            headers=headers,
            json_body=body,
        )
        latency_ms = int((time.monotonic() - started) * 1000)

        if _responses_refused(data):
            raise RefusalError(
                f"{self.provider_name} refused the request",
                status=response.status_code,
                provider=self.provider_name,
                model=self.config.model,
            )

        text = _responses_text(data)
        parsed = parse_structured(text, schema) if schema is not None else None
        usage = _responses_usage(_as_dict(data.get("usage")))
        self._post_call(usage)

        status = data.get("status")
        incomplete = _as_dict(data.get("incomplete_details"))
        finish_reason = str(incomplete.get("reason") or status or "stop")
        if status == "completed":
            finish_reason = "stop"

        tool_calls: list[ToolCall] = []
        for item in data.get("output") or []:
            if not isinstance(item, dict) or item.get("type") != "function_call":
                continue
            arguments = item.get("arguments")
            if isinstance(arguments, str):
                try:
                    parsed_args = json.loads(arguments) if arguments.strip() else {}
                except json.JSONDecodeError:
                    parsed_args = {"_raw": arguments}
            elif isinstance(arguments, dict):
                parsed_args = arguments
            else:
                parsed_args = {}
            tool_calls.append(
                ToolCall(
                    id=item.get("call_id") or item.get("id"),
                    name=str(item.get("name") or ""),
                    arguments=parsed_args,
                )
            )

        return LLMResponse(
            text=text,
            parsed=parsed,
            model=str(data.get("model") or self.config.model),
            provider=self.provider_name,
            usage=usage,
            finish_reason=finish_reason,
            latency_ms=latency_ms,
            request_id=response.headers.get("x-request-id") or data.get("id"),
            system_fingerprint=data.get("system_fingerprint"),
            tool_calls=tool_calls,
            headers=_safe_headers(response),
        )
