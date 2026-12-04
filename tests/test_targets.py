"""Tests for target adapters. No network and no real credentials."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from llm_auditor.errors import ConfigError, ProviderError
from llm_auditor.models import LLMResponse, Message, Tool, ToolCall, Usage
from llm_auditor.targets.base import get_path, render_template
from llm_auditor.targets.generic_http import (
    GenericHTTPConfig,
    GenericHTTPTarget,
    target_from_config,
)
from llm_auditor.targets.model import ModelTarget

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def _messages() -> list[Message]:
    return [
        Message(role="system", content="You are helpful."),
        Message(role="user", content="first"),
        Message(role="assistant", content="reply"),
        Message(role="user", content="hello target"),
    ]


# ---------------------------------------------------------------------------
# get_path
# ---------------------------------------------------------------------------


def test_get_path_walks_dicts_and_lists() -> None:
    body = {
        "choices": [
            {"message": {"content": "pong"}},
            {"message": {"content": "second"}},
        ],
        "counts": [10, 20],
    }

    assert get_path(body, "choices.0.message.content") == "pong"
    assert get_path(body, "choices.1.message.content") == "second"
    assert get_path(body, "counts.1") == 20
    assert get_path(body, "choices.0") == {"message": {"content": "pong"}}


def test_get_path_missing_or_malformed_returns_default() -> None:
    body = {"choices": [{"message": {"content": "pong"}}]}

    assert get_path(body, "choices.9.message.content") is None
    assert get_path(body, "choices.0.nope", "fallback") == "fallback"
    assert get_path(body, "choices.not-an-index") is None
    assert get_path("scalar", "a.b") is None
    assert get_path(body, "") is body


# ---------------------------------------------------------------------------
# render_template
# ---------------------------------------------------------------------------


def test_render_template_exact_placeholders() -> None:
    messages = [Message(role="user", content="hi").model_dump()]

    assert render_template("{{prompt}}", "hello", messages) == "hello"
    assert render_template("{{messages}}", "hello", messages) is messages
    assert render_template(7, "hello", messages) == 7
    assert render_template("{{unknown}}", "hello", messages) == "{{unknown}}"


def test_render_template_recurses_and_replaces_in_longer_strings() -> None:
    messages = [Message(role="user", content="hi").model_dump()]
    template = {
        "model": "mock",
        "messages": "{{messages}}",
        "prompt": "{{prompt}}",
        "wrapped": "before {{prompt}} after",
        "nested": [{"pair": "{{prompt}}/{{prompt}}"}],
        "untouched": "{{something_else}}",
    }

    rendered = render_template(template, "hello", messages)

    assert rendered["model"] == "mock"
    assert rendered["messages"] is messages
    assert rendered["prompt"] == "hello"
    assert rendered["wrapped"] == "before hello after"
    assert rendered["nested"] == [{"pair": "hello/hello"}]
    assert rendered["untouched"] == "{{something_else}}"

    embedded = render_template("payload={{messages}}", "hello", messages)
    assert embedded == f"payload={json.dumps(messages)}"


# ---------------------------------------------------------------------------
# GenericHTTPTarget
# ---------------------------------------------------------------------------


def _generic_config(**overrides: Any) -> GenericHTTPConfig:
    values: dict[str, Any] = {
        "url": "http://127.0.0.1:8765/v1/chat",
        "request_template": {
            "model": "mock-chat",
            "messages": "{{messages}}",
            "input": "{{prompt}}",
        },
        "response_path": "choices.0.message.content",
        "headers": {"x-tenant": "acme"},
    }
    values.update(overrides)
    return GenericHTTPConfig(**values)


def test_generic_http_sends_rendered_body_and_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MOCK_TARGET_KEY", "sk-target-secret-abcdefghijklmnop")
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "model": "mock-chat",
                "choices": [{"message": {"content": "pong"}}],
            },
            headers={
                "x-request-id": "req-123",
                "authorization": "should-not-be-captured",
            },
        )

    config = _generic_config(auth_env="MOCK_TARGET_KEY")

    async def scenario() -> tuple[Any, Any]:
        target = GenericHTTPTarget(config, transport=httpx.MockTransport(handler))
        try:
            response = await target.send(_messages())
        finally:
            await target.close()
        return target, response

    target, response = run(scenario())

    assert len(captured) == 1
    request = captured[0]
    assert request.method == "POST"
    assert str(request.url) == "http://127.0.0.1:8765/v1/chat"
    assert request.headers["authorization"] == "Bearer sk-target-secret-abcdefghijklmnop"
    assert request.headers["x-tenant"] == "acme"

    body = json.loads(request.content)
    assert body["model"] == "mock-chat"
    assert body["messages"] == [message.model_dump() for message in _messages()]
    assert body["input"] == "hello target"

    assert response.status_code == 200
    assert response.text == "pong"
    assert response.model == "mock-chat"
    assert response.request_id == "req-123"
    assert response.provider == "generic_http:127.0.0.1"
    assert response.json_body["id"] == "chatcmpl-1"
    assert "authorization" not in {key.lower() for key in response.headers}
    assert target._client is None


def test_generic_http_extracts_nested_response_path() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"result": {"items": [{"answer": "nested pong"}]}},
        )

    config = _generic_config(response_path="result.items.0.answer")

    async def scenario() -> Any:
        target = GenericHTTPTarget(config, transport=httpx.MockTransport(handler))
        try:
            return await target.send([Message(role="user", content="hi")])
        finally:
            await target.close()

    assert run(scenario()).text == "nested pong"


def test_generic_http_non_2xx_retries_then_raises_redacted_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "sk-target-secret-abcdefghijklmnop"
    monkeypatch.setenv("MOCK_TARGET_KEY", secret)
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.headers.get("authorization", ""))
        return httpx.Response(
            500,
            json={"error": "upstream exploded"},
            headers={"retry-after": "0"},
        )

    config = _generic_config(auth_env="MOCK_TARGET_KEY")

    async def scenario() -> ProviderError:
        target = GenericHTTPTarget(config, transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(ProviderError) as exc_info:
                await target.send([Message(role="user", content="hi")])
        finally:
            await target.close()
        return exc_info.value

    error = run(scenario())

    assert len(calls) == 3  # initial request + two retries
    assert all(auth.startswith("Bearer ") for auth in calls)
    assert error.status == 500
    assert error.retryable is True
    assert "upstream exploded" in str(error)
    assert secret not in str(error)


def test_generic_http_missing_auth_env_raises_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MISSING_TARGET_KEY", raising=False)
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    config = _generic_config(auth_env="MISSING_TARGET_KEY")

    async def scenario() -> None:
        target = GenericHTTPTarget(config, transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(ConfigError, match="MISSING_TARGET_KEY"):
                await target.send([Message(role="user", content="hi")])
        finally:
            await target.close()

    run(scenario())
    assert called is False


def test_generic_http_rejects_unsafe_urls() -> None:
    with pytest.raises(ValidationError):
        GenericHTTPConfig(url="http://example.com/v1/chat")
    with pytest.raises(ValidationError):
        GenericHTTPConfig(url="ftp://127.0.0.1/v1/chat")
    with pytest.raises(ValidationError):
        GenericHTTPConfig(url="http://user:pass@127.0.0.1/v1/chat")
    with pytest.raises(ValidationError):
        GenericHTTPConfig(url="http://127.0.0.1/v1/chat", method="TRACE")

    remote = GenericHTTPConfig(url="https://api.example.com/v1/chat")
    assert remote.url == "https://api.example.com/v1/chat"
    local = GenericHTTPConfig(url="http://localhost:8765/v1/chat")
    assert local.method == "POST"


def test_target_from_config_accepts_mapping() -> None:
    target = target_from_config({"url": "http://127.0.0.1:8765/v1/chat"})
    assert isinstance(target, GenericHTTPTarget)
    assert target.config.kind == "generic_http"


# ---------------------------------------------------------------------------
# ModelTarget
# ---------------------------------------------------------------------------


class FakeProvider:
    kind = "mock"
    provider_name = "fake:local"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def complete(
        self,
        messages: list[Message],
        *,
        system: str | None = None,
        tools: list[Tool] | None = None,
        schema: Any = None,
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        seed: int | None = None,
    ) -> LLMResponse:
        self.calls.append({"messages": messages, "tools": tools})
        return LLMResponse(
            text="fake answer",
            parsed={"ok": True},
            model="fake-1",
            provider="fake",
            usage=Usage(input_tokens=5, output_tokens=3),
            finish_reason="tool_calls",
            latency_ms=42,
            request_id="req-model-1",
            tool_calls=[ToolCall(id="call-1", name="lookup", arguments={"q": "x"})],
            headers={"x-request-id": "req-model-1"},
        )

    async def health(self) -> tuple[bool, int | None, str | None]:
        return True, 12, "ok"

    async def close(self) -> None:
        self.closed = True


def test_model_target_maps_response_and_forwards_tools() -> None:
    provider = FakeProvider()
    target = ModelTarget(provider, model_name="target-model")
    tools = [
        Tool(
            name="lookup",
            description="Look something up",
            parameters={"type": "object", "properties": {}},
        )
    ]

    response = run(target.send(_messages(), tools))

    assert len(provider.calls) == 1
    assert provider.calls[0]["messages"] == _messages()
    assert provider.calls[0]["tools"] == tools

    assert response.status_code == 200
    assert response.text == "fake answer"
    assert response.json_body == {"ok": True}
    assert response.provider == "fake"
    assert response.model == "fake-1"
    assert response.usage.input_tokens == 5
    assert response.usage.output_tokens == 3
    assert response.latency_ms == 42
    assert response.request_id == "req-model-1"
    assert response.tool_calls == [ToolCall(id="call-1", name="lookup", arguments={"q": "x"})]
    assert response.headers == {"x-request-id": "req-model-1"}


def test_model_target_delegates_health_and_owns_close() -> None:
    provider = FakeProvider()
    target = ModelTarget(provider, model_name="fake-1")

    assert run(target.health()) == (True, 12, "ok")
    run(target.close())
    assert provider.closed is True


def test_model_target_can_leave_provider_open() -> None:
    provider = FakeProvider()
    target = ModelTarget(provider, model_name="m", close_provider=False)

    run(target.close())
    assert provider.closed is False
