"""Typed errors used across the auditor.

Every error is safe to serialize: messages must never contain API keys or raw
target output. Callers should redact at the logging boundary as a second line of
defence.
"""

from __future__ import annotations

from typing import Any


class AuditorError(Exception):
    """Base class for all auditor errors."""


class ConfigError(AuditorError):
    """Configuration is missing or invalid."""


class ScopeError(AuditorError):
    """The target is not authorized or outside the declared scope."""


class ProviderError(AuditorError):
    """A model provider call failed."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        retryable: bool = False,
        retry_after: float | None = None,
        provider: str | None = None,
        model: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable
        self.retry_after = retry_after
        self.provider = provider
        self.model = model
        self.details = details or {}


class AuthError(ProviderError):
    """Authentication failed (401/403) or the key is missing."""


class RateLimitError(ProviderError):
    """The provider returned 429 or a quota error."""


class SchemaError(ProviderError):
    """The model output did not match the requested schema."""


class RefusalError(ProviderError):
    """The provider or model refused the request."""


class CapabilityError(ProviderError):
    """The provider does not support a required capability."""


class BudgetExceeded(AuditorError):
    """A run, role, or scenario budget would be exceeded."""

    def __init__(self, message: str, *, snapshot: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.snapshot = snapshot or {}


class EvidenceError(AuditorError):
    """Evidence could not be written or read safely."""
