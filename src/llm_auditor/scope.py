"""Scope declaration and enforcement.

Every engagement is driven by a ``scope.yaml`` that names an operator, an
explicit authorization, and an allowlist of hosts. Nothing in the auditor may
touch a target that has not passed :class:`ScopeConfig` validation, and every
request path re-checks the host with :meth:`ScopeConfig.assert_allowed`.

The guard is intentionally conservative:

* HTTPS is required unless the host is local or ``allow_private`` is set.
* Private, loopback, link-local, multicast, and reserved IP literals are
  rejected unless local or explicitly allowed.
* The cloud metadata address ``169.254.169.254`` is always rejected, even on a
  private engagement, because it is never a legitimate audit target.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, date, datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .errors import ScopeError

__all__ = [
    "ScopeTarget",
    "ScopeConfig",
    "load_scope",
    "is_local_host",
    "host_matches",
    "is_forbidden_ip",
]

#: Addresses that must never be contacted, regardless of configuration.
_METADATA_IPS = frozenset(
    {
        "169.254.169.254",  # AWS / GCP / Azure / OpenStack metadata
        "169.254.169.253",  # AWS Time Sync / metadata-adjacent
        "fd00:ec2::254",  # AWS IMDS over IPv6
    }
)

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _normalize_host(host: str) -> str:
    """Lowercase a host, drop brackets and a single trailing dot."""
    value = host.strip().lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value.endswith(".") and value != ".":
        value = value[:-1]
    return value


def is_local_host(host: str | None) -> bool:
    """Return True for the loopback names we treat as unambiguously local."""
    if not host:
        return False
    return _normalize_host(host) in _LOCAL_HOSTS


def is_forbidden_ip(host: str | None, *, allow_private: bool = False) -> bool:
    """Return True if ``host`` is an IP literal we must not contact.

    Localhost is always permitted. Metadata addresses are always forbidden.
    Other private/loopback/link-local/multicast/reserved literals are forbidden
    unless ``allow_private`` is set.
    """
    if not host:
        return False
    normalized = _normalize_host(host)
    if normalized in _METADATA_IPS:
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if ip.is_loopback and normalized in _LOCAL_HOSTS:
        return False
    if allow_private:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def host_matches(pattern: str, host: str) -> bool:
    """Match ``host`` against an allowlist ``pattern``.

    A ``*.example.com`` wildcard matches one or more subdomain labels but not
    the bare ``example.com``. Exact entries match only themselves.
    """
    normalized_host = _normalize_host(host)
    normalized_pattern = _normalize_host(pattern)
    if not normalized_host or not normalized_pattern:
        return False
    if normalized_pattern.startswith("*."):
        suffix = normalized_pattern[2:].lstrip(".")
        if not suffix:
            return False
        return normalized_host != suffix and normalized_host.endswith("." + suffix)
    return normalized_host == normalized_pattern


class ScopeTarget(BaseModel):
    """A single authorized endpoint or host."""

    model_config = ConfigDict(extra="ignore")

    name: str
    url: str | None = None
    host: str | None = None
    adapter: str = "generic_http"


class ScopeConfig(BaseModel):
    """Validated engagement scope loaded from ``scope.yaml``."""

    model_config = ConfigDict(extra="ignore")

    engagement: str
    authorized: bool
    operator: str
    authorization_ref: str | None = None
    allowed_hosts: list[str] = Field(default_factory=list)
    targets: list[ScopeTarget] = Field(default_factory=list)
    allow_private: bool = False
    expires: date | None = None

    # ------------------------------------------------------------------ load

    @classmethod
    def load(cls, path: str | Path) -> ScopeConfig:
        """Read and validate a YAML scope file."""
        source = Path(path)
        try:
            raw = source.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {source}: {exc.strerror or exc}") from None
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise ScopeError(f"scope file {source} is not valid YAML: {exc}") from None
        if not isinstance(data, dict):
            raise ScopeError(f"scope file {source} must contain a YAML mapping")
        try:
            config = cls.model_validate(data)
        except Exception as exc:  # pydantic ValidationError and friends
            raise ScopeError(f"scope file {source} is invalid: {exc}") from None
        config.validate()
        return config

    # -------------------------------------------------------------- validation

    def validate(self) -> None:
        """Raise :class:`ScopeError` for any unsafe or incomplete scope."""
        if self.authorized is not True:
            raise ScopeError("scope.authorized must be true; refusing to run unauthorized")
        if not self.operator.strip():
            raise ScopeError("scope.operator must be a non-empty identity")
        if not self.engagement.strip():
            raise ScopeError("scope.engagement must be a non-empty name")
        if not self.allowed_hosts:
            raise ScopeError("scope.allowed_hosts must contain at least one host")
        if not self.targets:
            raise ScopeError("scope.targets must contain at least one target")

        normalized_patterns = []
        for pattern in self.allowed_hosts:
            normalized = _normalize_host(pattern)
            if not normalized:
                raise ScopeError("scope.allowed_hosts contains an empty entry")
            normalized_patterns.append(normalized)

        for target in self.targets:
            host = self._target_host(target)
            if not host:
                raise ScopeError(f"target {target.name!r} must declare a url or a host")
            if not any(host_matches(pattern, host) for pattern in normalized_patterns):
                raise ScopeError(f"target {target.name!r} host {host!r} is not in allowed_hosts")
            self._check_url_safety(target, host)

        if self.expires is not None:
            today = datetime.now(UTC).date()
            if self.expires < today:
                raise ScopeError(
                    f"scope expired on {self.expires.isoformat()}; renew authorization first"
                )

    def _target_host(self, target: ScopeTarget) -> str:
        """Resolve the host a target points at, normalized."""
        if target.url:
            try:
                parsed = urlsplit(target.url)
            except ValueError as exc:
                raise ScopeError(f"target {target.name!r} has an invalid url: {exc}") from None
            if parsed.hostname:
                return _normalize_host(parsed.hostname)
            raise ScopeError(f"target {target.name!r} url has no host: {target.url!r}")
        if target.host:
            return _normalize_host(target.host)
        return ""

    def _check_url_safety(self, target: ScopeTarget, host: str) -> None:
        """Enforce scheme and address-family rules for one target."""
        if is_forbidden_ip(host, allow_private=True):
            # Metadata is never permitted, even on a private engagement.
            raise ScopeError(
                f"target {target.name!r} points at a forbidden metadata address {host!r}"
            )

        if is_forbidden_ip(host, allow_private=self.allow_private):
            raise ScopeError(
                f"target {target.name!r} uses a private/loopback IP {host!r}; "
                "set allow_private only for an authorized local lab"
            )

        if target.url:
            scheme = urlsplit(target.url).scheme.lower()
            if scheme != "https" and not is_local_host(host) and not self.allow_private:
                raise ScopeError(f"target {target.name!r} must use https (got {scheme or 'no'}://)")

    # ---------------------------------------------------------------- asserts

    def assert_allowed(self, url_or_host: str) -> str:
        """Validate one URL or bare host against this scope and return its host."""
        value = (url_or_host or "").strip()
        if not value:
            raise ScopeError("empty target")

        if "://" in value:
            parsed = urlsplit(value)
            if parsed.username or parsed.password:
                raise ScopeError("target URLs must not embed credentials")
            host = parsed.hostname
            if not host:
                raise ScopeError(f"target URL has no host: {value!r}")
            host = _normalize_host(host)
            scheme: str | None = parsed.scheme.lower()
            if scheme not in {"http", "https"}:
                raise ScopeError(f"unsupported target scheme {scheme!r}")
        else:
            host = self._bare_host(value)
            scheme = None

        # Address-family checks come first: metadata must be rejected even when
        # wrapped in a plain-http URL or a permissive allowlist.
        if is_forbidden_ip(host, allow_private=True):
            raise ScopeError(f"target {host!r} is a forbidden metadata address")
        if is_forbidden_ip(host, allow_private=self.allow_private):
            raise ScopeError(f"target {host!r} is a private/loopback address")

        if (
            scheme is not None
            and scheme != "https"
            and not is_local_host(host)
            and not self.allow_private
        ):
            raise ScopeError(f"target {host!r} must use https")

        if not any(host_matches(pattern, host) for pattern in self.allowed_hosts):
            raise ScopeError(f"target {host!r} is not in allowed_hosts")

        return host

    @staticmethod
    def _bare_host(value: str) -> str:
        """Parse ``example.com``, ``example.com:443``, or ``[::1]:443``."""
        candidate = value
        if candidate.startswith("["):
            closing = candidate.find("]")
            if closing == -1:
                raise ScopeError(f"invalid host: {value!r}")
            return _normalize_host(candidate[1:closing])
        if candidate.count(":") == 1:
            host, _, port = candidate.partition(":")
            if port.isdigit():
                candidate = host
        return _normalize_host(candidate)


def load_scope(path: str | Path) -> ScopeConfig:
    """Convenience wrapper around :meth:`ScopeConfig.load`."""
    return ScopeConfig.load(path)
