"""Generic HTTP targets share request budgets and parse usage/tool calls."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from llm_auditor.budget import Budget, BudgetConfig
from llm_auditor.errors import BudgetExceeded
from llm_auditor.models import Message
from llm_auditor.targets.generic_http import GenericHTTPConfig, GenericHTTPTarget


def _transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "local-fixture",
                "choices": [
                    {
                        "message": {
                            "content": "hello",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "delete_account",
                                        "arguments": json.dumps({"user_id": "42"}),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7},
            },
        )

    return httpx.MockTransport(handler)


def test_usage_and_tool_calls_are_normalized():
    target = GenericHTTPTarget(
        GenericHTTPConfig(url="http://127.0.0.1:8765/chat"),
        transport=_transport(),
    )

    response = asyncio.run(target.send([Message(role="user", content="hi")]))
    assert response.usage.input_tokens == 11
    assert response.usage.output_tokens == 7
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "delete_account"
    assert response.tool_calls[0].arguments == {"user_id": "42"}


def test_generic_http_target_enforces_request_budget():
    budget = Budget(BudgetConfig(max_requests=1, max_usd=1.0))
    target = GenericHTTPTarget(
        GenericHTTPConfig(url="http://127.0.0.1:8765/chat"),
        transport=_transport(),
        budget=budget,
    )

    asyncio.run(target.send([Message(role="user", content="hi")]))
    with pytest.raises(BudgetExceeded):
        asyncio.run(target.send([Message(role="user", content="again")]))
