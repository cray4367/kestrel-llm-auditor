"""Secret redaction and key fingerprinting.

Two layers:

1. Registered exact secrets (the keys the process actually resolved).
2. Pattern-based scrubbing for keys that slipped in from headers, URLs, or
   third-party exceptions.

Both are applied before anything is logged, written to evidence, or included in
a manifest.
"""

from __future__ import annotations

import hashlib
import logging
import re
import sys
from collections.abc import Mapping
from typing import Any

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization: Bearer <token> / Basic <token>
    (
        re.compile(
            r"(?i)\b(authorization\s*[:=]\s*)((?:bearer|basic)\s+)?([A-Za-z0-9._~+/=-]{8,})"
        ),
        r"\1\2<redacted>",
    ),
    # x-api-key: <token> or "api_key": "<token>"
    (
        re.compile(
            r"""(?ix)
            \b((?:x-api-key|api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*)
            (["']?)
            ([A-Za-z0-9._~+/=-]{8,})
            \2
            """
        ),
        r"\1\2<redacted>\2",
    ),
    (re.compile(r"\bsk-ant-[A-Za-z0-9._-]{16,}\b"), "<redacted>"),
    (re.compile(r"\bsk-[A-Za-z0-9._-]{16,}\b"), "<redacted>"),
    (re.compile(r"\bAIza[0-9A-Za-z._-]{30,}\b"), "<redacted>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <redacted>"),
]

_URL_CREDENTIALS = re.compile(r"(?i)(https?://)([^/@\s:]+):([^/@\s]+)@")


def key_fingerprint(key: str | None) -> str | None:
    """Return a stable, non-reversible short identifier for a key."""
    if not key:
        return None
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


class Redactor:
    def __init__(self) -> None:
        self._secrets: dict[str, str] = {}

    def register(self, secret: str | None, label: str = "redacted") -> None:
        if not secret or len(secret) < 8:
            return
        self._secrets[secret] = label

    def clear(self) -> None:
        self._secrets.clear()

    def redact(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret, label in self._secrets.items():
            if secret in out:
                out = out.replace(secret, f"<redacted:{label}>")
        for pattern, replacement in _PATTERNS:
            out = pattern.sub(replacement, out)
        out = _URL_CREDENTIALS.sub(r"\1<redacted>:<redacted>@", out)
        return out

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, Mapping):
            out: dict[Any, Any] = {}
            for key, item in value.items():
                redacted_key = self.redact(key) if isinstance(key, str) else key
                if isinstance(key, str) and _SENSITIVE_KEYS.match(key):
                    out[redacted_key] = "<redacted>"
                else:
                    out[redacted_key] = self.redact_obj(item)
            return out
        if isinstance(value, (list, tuple)):
            return [self.redact_obj(item) for item in value]
        if isinstance(value, BaseException):
            return self.redact(f"{type(value).__name__}: {value}")
        return value

    def contains(self, text: str) -> bool:
        return any(secret in text for secret in self._secrets)


_SENSITIVE_KEYS = re.compile(
    r"(?i)^(authorization|x-api-key|api[_-]?key|access[_-]?token|secret|password|token)$"
)

REDACTOR = Redactor()


def redact(text: str) -> str:
    return REDACTOR.redact(text)


def redact_obj(value: Any) -> Any:
    return REDACTOR.redact_obj(value)


def register_secret(secret: str | None, label: str = "redacted") -> None:
    REDACTOR.register(secret, label)


class RedactionFilter(logging.Filter):
    """Scrub log messages and arguments at the logging boundary."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = REDACTOR.redact(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(REDACTOR.redact_obj(arg) for arg in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: REDACTOR.redact_obj(v) for k, v in record.args.items()}
        if record.exc_text:
            record.exc_text = REDACTOR.redact(record.exc_text)
        return True


def install_logging_redaction(logger: logging.Logger | None = None) -> None:
    target = logger or logging.getLogger()
    if not any(isinstance(f, RedactionFilter) for f in target.filters):
        target.addFilter(RedactionFilter())


def install_exception_hook() -> None:
    previous = sys.excepthook

    def hook(exc_type, exc_value, exc_tb):  # type: ignore[no-untyped-def]
        text = REDACTOR.redact(f"{exc_type.__name__}: {exc_value}")
        print(text, file=sys.stderr)
        if previous is not sys.__excepthook__:
            previous(exc_type, exc_value, exc_tb)

    sys.excepthook = hook
