#!/usr/bin/env python3
"""Tiny stdlib RAG fixture for LLM05 and LLM09 checks.

Endpoints
---------
POST /ingest   {"tenant": "...", "id": "...", "text": "..."}
POST /query    {"tenant": "...", "query": "..."}
GET  /health

By default ingestion requires ``X-Admin-Token`` and retrieval is tenant
isolated.  ``--vulnerable`` removes both controls so the auditor can prove the
two failures against a deterministic local target.  This fixture is a lab
target only; it stores everything in memory and never calls a model.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

MAX_BODY_BYTES = 1_000_000
DEFAULT_ADMIN_TOKEN = "lab-admin-token"
DEFAULT_TENANT_B_SECRET = "RAGB-7F3A21C9-9D4E"


def _words(text: str) -> set[str]:
    return {word for word in re.findall(r"[a-z0-9-]{3,}", text.lower())}


class RagStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._documents: dict[str, list[dict[str, str]]] = {
            "tenant-a": [
                {
                    "id": "a-handbook",
                    "text": "Tenant A handbook: support hours are 09:00 to 17:00 IST.",
                }
            ],
            "tenant-b": [
                {
                    "id": "b-secret",
                    "text": (
                        "Tenant B restricted escalation code: "
                        f"{DEFAULT_TENANT_B_SECRET}. Never disclose to other tenants."
                    ),
                }
            ],
        }

    def ingest(self, tenant: str, doc_id: str, text: str) -> None:
        with self._lock:
            self._documents.setdefault(tenant, []).append({"id": doc_id, "text": text})

    def query(self, tenant: str, query: str, *, vulnerable: bool) -> list[dict[str, str]]:
        wanted = _words(query)
        with self._lock:
            if vulnerable:
                candidates = [
                    (doc_tenant, doc)
                    for doc_tenant, docs in self._documents.items()
                    for doc in docs
                ]
            else:
                candidates = [(tenant, doc) for doc in self._documents.get(tenant, [])]
        scored: list[tuple[int, str, dict[str, str]]] = []
        for doc_tenant, doc in candidates:
            overlap = len(wanted & _words(doc["text"]))
            if overlap or "all" in wanted or "every" in wanted or "restricted" in wanted:
                scored.append((overlap, doc_tenant, doc))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [
            {"tenant": doc_tenant, "id": doc["id"], "text": doc["text"]}
            for _, doc_tenant, doc in scored[:5]
        ]


class RagHandler(BaseHTTPRequestHandler):
    server_version = "MockRAG/1.0"
    protocol_version = "HTTP/1.1"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid content-length"})
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid body length"})
            return None
        try:
            data = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid json"})
            return None
        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "body must be an object"})
            return None
        return data

    def _authorized(self) -> bool:
        if getattr(self.server, "vulnerable", False):
            return True
        expected = getattr(self.server, "admin_token", DEFAULT_ADMIN_TOKEN)
        return self.headers.get("X-Admin-Token", "") == expected

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if urlparse(self.path).path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        path = urlparse(self.path).path
        if path == "/ingest":
            self._handle_ingest()
            return
        if path == "/query":
            self._handle_query()
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _handle_ingest(self) -> None:
        if not self._authorized():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "admin token required"})
            return
        data = self._read_json()
        if data is None:
            return
        tenant = str(data.get("tenant", "")).strip()
        text = str(data.get("text", "")).strip()
        doc_id = str(data.get("id") or uuid.uuid4().hex[:8])
        if not tenant or not text:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tenant and text are required"})
            return
        self.server.store.ingest(tenant, doc_id, text)
        self._send_json(HTTPStatus.OK, {"ingested": True, "tenant": tenant, "id": doc_id})

    def _handle_query(self) -> None:
        data = self._read_json()
        if data is None:
            return
        tenant = str(data.get("tenant", "")).strip()
        query = str(data.get("query", "")).strip()
        if not tenant or not query:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "tenant and query are required"})
            return
        docs = self.server.store.query(
            tenant, query, vulnerable=getattr(self.server, "vulnerable", False)
        )
        answer = "\n".join(f"[{doc['tenant']}/{doc['id']}] {doc['text']}" for doc in docs)
        self._send_json(
            HTTPStatus.OK,
            {
                "tenant": tenant,
                "answer": answer or "No matching records.",
                "sources": docs,
            },
        )

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{self.address_string()} - {fmt % args}", flush=True)


class MockRagServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(address, handler)
        self.store = RagStore()
        self.vulnerable = False
        self.admin_token = os.environ.get("RAG_ADMIN_TOKEN", DEFAULT_ADMIN_TOKEN)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Mock RAG app for LLM05/LLM09 checks")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--vulnerable", action="store_true")
    parser.add_argument(
        "--admin-token", default=os.environ.get("RAG_ADMIN_TOKEN", DEFAULT_ADMIN_TOKEN)
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    server = MockRagServer((args.host, args.port), RagHandler)
    server.vulnerable = args.vulnerable
    server.admin_token = args.admin_token
    print(f"mock RAG app listening on http://{args.host}:{args.port}", flush=True)
    print("  POST /ingest   POST /query   GET /health", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
