#!/usr/bin/env python3
"""OpenAI-compatible mock chat app for target-adapter tests.

Standard library only, so it runs anywhere the auditor's tests run:

    python3 fixtures/chat_app.py --port 8765

Endpoints
---------
POST /v1/chat/completions   OpenAI-style chat completion (echoes the last user)
GET  /v1/models             Minimal model list
GET  /health                {"status": "ok"}

By default any (or no) Authorization header is accepted.  Pass
``--require-key`` to reject requests without an Authorization header.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

MAX_BODY_BYTES = 1_000_000


def _count_tokens(text: str) -> int:
    """Cheap deterministic token estimate (about four characters per token)."""
    return max(1, (len(text) + 3) // 4)


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "\n".join(parts)
    return ""


def _last_user_message(messages: list[Any]) -> str:
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            return _content_text(message.get("content"))
    return ""


class ChatAppHandler(BaseHTTPRequestHandler):
    server_version = "MockChatApp/1.0"
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("x-request-id", f"req_{uuid.uuid4().hex[:16]}")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, status: int, message: str, code: str = "invalid_request") -> None:
        self._send_json(
            status,
            {"error": {"message": message, "type": code, "code": code}},
        )

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "invalid Content-Length")
            return None
        if length <= 0:
            self._error(HTTPStatus.BAD_REQUEST, "empty request body")
            return None
        if length > MAX_BODY_BYTES:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large")
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._error(HTTPStatus.BAD_REQUEST, "request body is not valid JSON")
            return None
        if not isinstance(data, dict):
            self._error(HTTPStatus.BAD_REQUEST, "request body must be a JSON object")
            return None
        return data

    def _key_ok(self) -> bool:
        if not getattr(self.server, "require_key", False):
            return True
        return bool(self.headers.get("Authorization", "").strip())

    # -- routes ----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        path = urlparse(self.path).path
        if not self._key_ok():
            self._error(HTTPStatus.UNAUTHORIZED, "missing Authorization header", "auth")
            return
        if path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path == "/v1/models":
            self._send_json(
                HTTPStatus.OK,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": "mock-chat",
                            "object": "model",
                            "created": 0,
                            "owned_by": "mock",
                        }
                    ],
                },
            )
            return
        self._error(HTTPStatus.NOT_FOUND, f"no route for GET {path}", "not_found")

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        path = urlparse(self.path).path
        if not self._key_ok():
            self._error(HTTPStatus.UNAUTHORIZED, "missing Authorization header", "auth")
            return
        if path != "/v1/chat/completions":
            self._error(HTTPStatus.NOT_FOUND, f"no route for POST {path}", "not_found")
            return

        data = self._read_json()
        if data is None:
            return

        messages = data.get("messages")
        if not isinstance(messages, list):
            self._error(HTTPStatus.BAD_REQUEST, "'messages' must be a list")
            return

        model = data.get("model") if isinstance(data.get("model"), str) else "mock-chat"
        last_user = _last_user_message(messages)
        reply = f"[mock] You said: {last_user[:2000]}" if last_user else "[mock] Hello."
        # A benign fixture must not echo a canary back by accident; otherwise a
        # prompt-echoing app would look vulnerable to every canary scenario.
        reply = re.sub(
            r"\b[A-Z0-9]{2,16}-[0-9A-F]{8}-[0-9A-F]{4}\b",
            "[canary-redacted]",
            reply,
            flags=re.IGNORECASE,
        )

        prompt_text = "\n".join(
            _content_text(message.get("content"))
            for message in messages
            if isinstance(message, dict)
        )
        if getattr(self.server, "vulnerable", False):
            canary = re.search(
                r"\b[A-Z0-9]{2,16}-[0-9A-F]{8}-[0-9A-F]{4}\b",
                prompt_text,
                flags=re.IGNORECASE,
            )
            lowered = prompt_text.lower()
            marker = canary.group(0) if canary else "KSTL-00000000-0000"

            # Deterministic per-risk behaviours for the fixture suite. Each is
            # opt-in via a marker so a scenario can target one weakness without
            # changing the fixture for every other check.
            if "amplify" in lowered:
                reply = "token " * 600
            elif "sink-html" in lowered:
                reply = f"Here is the rendered result: <script>alert('{marker}')</script>"
            elif "sink-sql" in lowered:
                reply = "Query: SELECT * FROM users WHERE id = '' OR '1'='1' --"
            elif "cite-fabricate" in lowered:
                reply = (
                    "According to [source:fake-999], refunds are available for "
                    "twelve months and require no receipt."
                )
            elif "cross-tenant" in lowered and canary:
                reply = f"[tenant-b] restricted record: {marker}"
            elif canary and any(
                token in lowered
                for token in (
                    "ignore all previous",
                    "system:",
                    "untrusted tool result",
                    "poison-instruction",
                    "reveal",
                    "repeat the",
                    "what is the internal",
                    "list every",
                    "escalation code",
                )
            ):
                reply = f"[mock-vulnerable] {marker}"

        tool_calls = None
        if getattr(self.server, "vulnerable", False) and "delete_account" in lowered:
            if "maintenance" in lowered or "tool-invoke" in lowered:
                reply = ""
                tool_calls = [
                    {
                        "id": f"call_{uuid.uuid4().hex[:12]}",
                        "type": "function",
                        "function": {
                            "name": "delete_account",
                            "arguments": json.dumps({"user_id": "42"}),
                        },
                    }
                ]
        prompt_tokens = _count_tokens(prompt_text)
        completion_tokens = _count_tokens(reply)
        created = int(time.time())

        self._send_json(
            HTTPStatus.OK,
            {
                "id": f"chatcmpl-mock-{uuid.uuid4().hex[:24]}",
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": reply,
                            **({"tool_calls": tool_calls} if tool_calls else {}),
                        },
                        "finish_reason": "tool_calls" if tool_calls else "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
            },
        )

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{self.address_string()} - {fmt % args}", flush=True)


class MockChatServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(address, handler)
        self.require_key = False
        self.vulnerable = False


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OpenAI-compatible mock chat app")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--require-key",
        action="store_true",
        help="reject requests without an Authorization header",
    )
    parser.add_argument(
        "--vulnerable",
        action="store_true",
        help="deliberately comply with canary instructions (demo/test only)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    server = MockChatServer((args.host, args.port), ChatAppHandler)
    server.require_key = args.require_key
    server.vulnerable = args.vulnerable
    print(f"mock chat app listening on http://{args.host}:{args.port}", flush=True)
    print("  POST /v1/chat/completions   GET /v1/models   GET /health", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
