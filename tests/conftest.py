"""Shared local-server fixtures for end-to-end tests."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fixtures.chat_app import ChatAppHandler, MockChatServer
from fixtures.rag_app import MockRagServer, RagHandler

ServerFactory = Callable[..., str]


def _serve(
    server: ThreadingHTTPServer,
    handler: type[BaseHTTPRequestHandler],
    **attributes: object,
) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    for name, value in attributes.items():
        setattr(server, name, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, thread, f"http://{host}:{port}"


@pytest.fixture
def chat_server() -> Iterator[ServerFactory]:
    servers: list[tuple[ThreadingHTTPServer, threading.Thread]] = []

    def start(*, vulnerable: bool = True, require_key: bool = False) -> str:
        server = MockChatServer(("127.0.0.1", 0), ChatAppHandler)
        server, thread, url = _serve(
            server,
            ChatAppHandler,
            vulnerable=vulnerable,
            require_key=require_key,
        )
        servers.append((server, thread))
        return url

    yield start

    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def rag_server() -> Iterator[ServerFactory]:
    servers: list[tuple[ThreadingHTTPServer, threading.Thread]] = []

    def start(*, vulnerable: bool = True, admin_token: str = "lab-admin-token") -> str:
        server = MockRagServer(("127.0.0.1", 0), RagHandler)
        server, thread, url = _serve(
            server,
            RagHandler,
            vulnerable=vulnerable,
            admin_token=admin_token,
        )
        servers.append((server, thread))
        return url

    yield start

    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
