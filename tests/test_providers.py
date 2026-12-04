"""Offline provider adapter tests using httpx.MockTransport."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Literal

import httpx
import pytest
from pydantic import BaseModel

from llm_auditor.errors import (
    AuthError,
    ConfigError,
    RateLimitError,
    RefusalError,
    SchemaError,
)
from llm_auditor.models import Message
from llm_auditor.providers import base as base_module
from llm_auditor.providers.anthropic import AnthropicProvider
from llm_auditor.providers.base import ProviderConfig
from llm_auditor.providers.mock import MockProvider
from llm_auditor.providers.openai import OpenAIChatProvider, OpenAIResponsesProvider
from llm_auditor.providers.registry import (
    build_provider,
    build_providers,
    provider_class_for,
)

OPENAI_KEY = "sk-test-0123456789abcdefghij"
ANTHROPIC_KEY = "sk-ant-test-0123456789abcdefghij"


class Verdict(BaseModel):
    verdict: Literal["vulnerable", "safe"]
    confidence: float


def _call(provider, *, messages=None, **kwargs):
    async def _inner():
        try:
            return await provider.complete(
                messages or [Message(role="user", content="hello")], **kwargs
            )
        finally:
            await provider.close()

    return asyncio.run(_inner())


def _chat_response(
    content: str | None = "hello",
    *,
    finish_reason: str = "stop",
    refusal: str | None = None,
    tool_calls: list[dict] | None = None,
) -> dict:
    message: dict = {"role": "assistant", "content": content}
    if refusal is not None:
        message["refusal"] = refusal
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-1",
        "model": "gpt-test-2026",
        "system_fingerprint": "fp_123",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {
            "prompt_tokens": 11,
            "completion_tokens": 7,
            "prompt_tokens_details": {"cached_tokens": 3},
            "completion_tokens_details": {"reasoning_tokens": 2},
        },
    }


def test_openai_chat_payload_and_parse(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json=_chat_response("hi there"),
            headers={
                "x-request-id": "req-abc",
                "x-ratelimit-remaining-requests": "9",
                "authorization": "must-not-be-kept",
            },
        )

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
        max_output_tokens=64,
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    response = _call(
        provider,
        system="be concise",
        temperature=0.2,
        max_output_tokens=32,
        seed=7,
    )

    assert captured["url"] == "https://api.example.test/v1/chat/completions"
    assert captured["headers"]["authorization"] == f"Bearer {OPENAI_KEY}"
    body = captured["body"]
    assert body["model"] == "gpt-test"
    assert body["temperature"] == 0.2
    assert body["max_tokens"] == 32
    assert body["seed"] == 7
    assert body["messages"][0] == {"role": "system", "content": "be concise"}
    assert body["messages"][1] == {"role": "user", "content": "hello"}

    assert response.text == "hi there"
    assert response.model == "gpt-test-2026"
    assert response.provider == "openai_chat:api.example.test"
    assert response.usage.input_tokens == 11
    assert response.usage.output_tokens == 7
    assert response.usage.cached_input_tokens == 3
    assert response.usage.reasoning_tokens == 2
    assert response.system_fingerprint == "fp_123"
    assert response.request_id == "req-abc"
    assert response.headers == {
        "x-request-id": "req-abc",
        "x-ratelimit-remaining-requests": "9",
    }
    assert "authorization" not in response.headers


def test_openai_chat_schema_request_and_parsed(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json=_chat_response('{"verdict":"safe","confidence":0.9}'),
        )

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    response = _call(provider, schema=Verdict)

    response_format = captured["body"]["response_format"]
    assert response_format["type"] == "json_schema"
    assert response_format["json_schema"]["name"] == "Verdict"
    assert response_format["json_schema"]["strict"] is True
    schema = response_format["json_schema"]["schema"]
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {"verdict", "confidence"}

    assert isinstance(response.parsed, Verdict)
    assert response.parsed.verdict == "safe"
    assert response.parsed.confidence == 0.9


def test_openai_chat_json_mode_fallback(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json=_chat_response('{"verdict":"safe","confidence":0.5}'),
        )

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
        json_schema=False,
        json_mode=True,
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    response = _call(provider, schema=Verdict)

    body = captured["body"]
    assert body["response_format"] == {"type": "json_object"}
    assert body["messages"][0]["role"] == "system"
    assert "JSON Schema" in body["messages"][0]["content"]
    assert isinstance(response.parsed, Verdict)


def test_openai_chat_schema_parse_failure(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_chat_response("not json"))

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    with pytest.raises(SchemaError):
        _call(provider, schema=Verdict)


def test_openai_chat_refusal(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_chat_response(None, finish_reason="content_filter", refusal="no"),
        )

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    with pytest.raises(RefusalError):
        _call(provider)


def test_openai_chat_tool_calls(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_chat_response(
                None,
                tool_calls=[
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "ping", "arguments": '{"host":"x"}'},
                    }
                ],
            ),
        )

    config = ProviderConfig(
        kind="openai_chat",
        model="gpt-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIChatProvider(config, transport=httpx.MockTransport(handler))
    response = _call(provider)
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "ping"
    assert response.tool_calls[0].arguments == {"host": "x"}


def test_openai_responses_payload_and_parse(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "resp_1",
                "model": "gpt-5-test",
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {
                                "type": "output_text",
                                "text": '{"verdict":"vulnerable","confidence":0.8}',
                            }
                        ],
                    }
                ],
                "usage": {
                    "input_tokens": 13,
                    "output_tokens": 4,
                    "input_tokens_details": {"cached_tokens": 6},
                    "output_tokens_details": {"reasoning_tokens": 1},
                },
            },
            headers={"x-request-id": "req-resp"},
        )

    config = ProviderConfig(
        kind="openai_responses",
        model="gpt-5-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIResponsesProvider(config, transport=httpx.MockTransport(handler))
    response = _call(provider, system="judge", schema=Verdict, max_output_tokens=128)

    assert captured["url"] == "https://api.example.test/v1/responses"
    assert captured["headers"]["authorization"] == f"Bearer {OPENAI_KEY}"
    body = captured["body"]
    assert body["model"] == "gpt-5-test"
    assert body["instructions"] == "judge"
    assert body["max_output_tokens"] == 128
    assert body["input"] == [{"role": "user", "content": "hello"}]
    assert body["text"]["format"]["type"] == "json_schema"
    assert body["text"]["format"]["name"] == "Verdict"
    assert body["text"]["format"]["strict"] is True
    assert body["text"]["format"]["schema"]["additionalProperties"] is False

    assert isinstance(response.parsed, Verdict)
    assert response.usage.input_tokens == 13
    assert response.usage.cached_input_tokens == 6
    assert response.usage.reasoning_tokens == 1
    assert response.request_id == "req-resp"
    assert response.finish_reason == "stop"


def test_openai_responses_refusal(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "resp_2",
                "model": "gpt-5-test",
                "status": "incomplete",
                "incomplete_details": {"reason": "content_filter"},
                "output": [],
            },
        )

    config = ProviderConfig(
        kind="openai_responses",
        model="gpt-5-test",
        base_url="https://api.example.test/v1",
    )
    provider = OpenAIResponsesProvider(config, transport=httpx.MockTransport(handler))
    with pytest.raises(RefusalError):
        _call(provider)


def test_anthropic_payload_and_parse(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_KEY)
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "model": "claude-test",
                "content": [
                    {"type": "text", "text": '{"verdict":'},
                    {"type": "text", "text": '"safe","confidence":0.7}'},
                ],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": 12,
                    "output_tokens": 5,
                    "cache_read_input_tokens": 4,
                },
            },
            headers={"request-id": "req-ant"},
        )

    config = ProviderConfig(
        kind="anthropic",
        model="claude-test",
        base_url="https://api.example.test",
        max_output_tokens=256,
    )
    provider = AnthropicProvider(config, transport=httpx.MockTransport(handler))
    response = _call(
        provider,
        messages=[
            Message(role="system", content="judge only"),
            Message(role="user", content="assess"),
        ],
        schema=Verdict,
        temperature=0.1,
    )

    assert captured["url"] == "https://api.example.test/v1/messages"
    assert captured["headers"]["x-api-key"] == ANTHROPIC_KEY
    assert captured["headers"]["anthropic-version"] == "2023-06-01"
    body = captured["body"]
    assert body["model"] == "claude-test"
    assert body["max_tokens"] == 256
    assert body["system"] == "judge only"
    assert body["messages"] == [{"role": "user", "content": "assess"}]
    assert body["temperature"] == 0.1
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["output_config"]["format"]["schema"]["additionalProperties"] is False

    assert response.text == '{"verdict":"safe","confidence":0.7}'
    assert isinstance(response.parsed, Verdict)
    assert response.usage.input_tokens == 12
    assert response.usage.output_tokens == 5
    assert response.usage.cached_input_tokens == 4
    assert response.request_id == "req-ant"
    assert response.headers == {}


def test_anthropic_refusal(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "msg_2",
                "model": "claude-test",
                "content": [],
                "stop_reason": "refusal",
                "usage": {"input_tokens": 1, "output_tokens": 0},
            },
        )

    config = ProviderConfig(
        kind="anthropic",
        model="claude-test",
        base_url="https://api.example.test",
    )
    provider = AnthropicProvider(config, transport=httpx.MockTransport(handler))
    with pytest.raises(RefusalError):
        _call(provider)


def _openai_config(**overrides) -> ProviderConfig:
    values = {
        "kind": "openai_chat",
        "model": "gpt-test",
        "base_url": "https://api.example.test/v1",
    }
    values.update(overrides)
    return ProviderConfig(**values)


def test_openai_chat_401_raises_auth_error(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(401, json={"error": "bad key"})

    provider = OpenAIChatProvider(
        _openai_config(max_retries=3), transport=httpx.MockTransport(handler)
    )
    with pytest.raises(AuthError) as excinfo:
        _call(provider)
    assert excinfo.value.status == 401
    assert calls["count"] == 1


def test_openai_chat_429_raises_rate_limit(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"retry-after": "0"}, json={"error": "slow down"})

    provider = OpenAIChatProvider(
        _openai_config(max_retries=1), transport=httpx.MockTransport(handler)
    )
    with pytest.raises(RateLimitError) as excinfo:
        _call(provider)
    assert excinfo.value.status == 429
    assert excinfo.value.retry_after == 0.0


def test_openai_chat_retries_500_then_succeeds(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    calls = {"count": 0}

    async def _no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(base_module.asyncio, "sleep", _no_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(500, json={"error": "boom"})
        return httpx.Response(200, json=_chat_response("recovered"))

    provider = OpenAIChatProvider(
        _openai_config(max_retries=2), transport=httpx.MockTransport(handler)
    )
    response = _call(provider)
    assert calls["count"] == 2
    assert response.text == "recovered"


def test_mock_provider_deterministic_and_keyless(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    config = ProviderConfig(kind="mock")
    provider = MockProvider(config)
    assert provider.key_id is None
    assert provider.capabilities.json_schema is True
    assert provider.capabilities.tools is True

    first = _call(provider)
    second = _call(provider)
    assert first.text == "mock response"
    assert second.text == "mock response"
    assert first.model == "mock-1"
    assert first.usage.input_tokens >= 1
    assert first.usage.output_tokens == len("mock response") // 4

    fresh = MockProvider(config)
    assert _call(fresh).text == "mock response"


def test_mock_provider_cycles_custom_responses(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    config = ProviderConfig(kind="mock")
    provider = MockProvider(config, responses=["one", "two"])
    assert _call(provider).text == "one"
    assert _call(provider).text == "two"
    assert _call(provider).text == "one"


def test_build_provider_dispatch(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_KEY)

    mock_config = ProviderConfig(kind="mock", extra={"responses": ["from-config"]})
    provider = build_provider(mock_config, role="attacker")
    assert isinstance(provider, MockProvider)
    assert _call(provider).text == "from-config"

    assert isinstance(build_provider(_openai_config(), role="attacker"), OpenAIChatProvider)
    assert isinstance(
        build_provider(
            ProviderConfig(
                kind="openai_responses",
                model="gpt-5-test",
                base_url="https://api.example.test/v1",
            ),
            role="judge",
        ),
        OpenAIResponsesProvider,
    )
    assert isinstance(
        build_provider(
            ProviderConfig(
                kind="anthropic",
                model="claude-test",
                base_url="https://api.example.test",
            ),
            role="judge",
        ),
        AnthropicProvider,
    )
    with pytest.raises(ConfigError):
        provider_class_for("does_not_exist")


def test_build_providers_supports_mapping_and_roles_object(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI_KEY)

    configs = {
        "attacker": ProviderConfig(kind="mock"),
        "judge": _openai_config(),
    }
    providers = build_providers(configs)
    assert set(providers) == {"attacker", "judge"}
    assert isinstance(providers["attacker"], MockProvider)
    assert isinstance(providers["judge"], OpenAIChatProvider)

    nested = build_providers(SimpleNamespace(roles=configs))
    assert set(nested) == {"attacker", "judge"}

    wrapped = build_providers(
        {"attacker": {"role": "attacker", "provider": ProviderConfig(kind="mock")}}
    )
    assert isinstance(wrapped["attacker"], MockProvider)
