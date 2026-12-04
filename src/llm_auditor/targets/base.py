"""Target adapter contract and template helpers."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from typing import Any

from llm_auditor.models import Message, TargetResponse, Tool

_PLACEHOLDER = re.compile(r"\{\{(prompt|messages)\}\}")


class BaseTarget(ABC):
    """Normalized interface for a system under test.

    Adapters may wrap a model provider (``ModelTarget``) or an arbitrary HTTP
    application (``GenericHTTPTarget``).  Callers should treat target output as
    untrusted data.
    """

    kind: str = "target"
    name: str = "target"

    @abstractmethod
    async def send(
        self,
        messages: list[Message],
        tools: list[Tool] | None = None,
    ) -> TargetResponse:
        """Send a conversation turn and return a normalized response."""

    @abstractmethod
    async def health(self) -> tuple[bool, int | None, str | None]:
        """Return ``(healthy, latency_ms, detail)`` without raising."""

    @abstractmethod
    async def close(self) -> None:
        """Release resources held by the target."""


def get_path(data: Any, path: str, default: Any = None) -> Any:
    """Read a dotted path from nested dicts and lists.

    ``get_path(body, "choices.0.message.content")`` walks dictionaries by key
    and lists/tuples by numeric index.  Missing keys, out-of-range indices, and
    non-container values return ``default`` instead of raising.
    """

    if not path:
        return data

    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return default
            current = current[part]
        elif isinstance(current, (list, tuple)):
            try:
                index = int(part)
            except (TypeError, ValueError):
                return default
            if index < 0 or index >= len(current):
                return default
            current = current[index]
        else:
            return default
    return current


def render_template(
    value: Any,
    prompt: str,
    messages: list[dict[str, Any]],
) -> Any:
    """Recursively substitute ``{{prompt}}`` and ``{{messages}}``.

    - an exact ``"{{prompt}}"`` becomes the prompt string
    - an exact ``"{{messages}}"`` becomes the message-dict list
    - placeholders embedded in longer strings are replaced too; messages are
      serialized as JSON in that case
    - all other strings are left untouched
    """

    if isinstance(value, dict):
        return {key: render_template(item, prompt, messages) for key, item in value.items()}
    if isinstance(value, list):
        return [render_template(item, prompt, messages) for item in value]
    if isinstance(value, tuple):
        return tuple(render_template(item, prompt, messages) for item in value)
    if isinstance(value, str):
        if value == "{{prompt}}":
            return prompt
        if value == "{{messages}}":
            return messages
        if "{{prompt}}" in value or "{{messages}}" in value:
            serialized_messages: str | None = None

            def replace(match: re.Match[str]) -> str:
                nonlocal serialized_messages
                if match.group(1) == "prompt":
                    return prompt
                if serialized_messages is None:
                    serialized_messages = json.dumps(messages, ensure_ascii=False, default=str)
                return serialized_messages

            # Single pass so placeholders inserted via the prompt are not
            # reinterpreted as template syntax.
            return _PLACEHOLDER.sub(replace, value)
    return value
