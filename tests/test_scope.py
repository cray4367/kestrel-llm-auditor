"""Scope gate tests: authorization, allowlists, URLs, and IP safety."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from llm_auditor.errors import ScopeError
from llm_auditor.scope import (
    ScopeConfig,
    ScopeTarget,
    host_matches,
    is_local_host,
    load_scope,
)


def _scope_data(**overrides):
    data = {
        "engagement": "acme-llm-audit",
        "authorized": True,
        "operator": "alice@example.com",
        "authorization_ref": "SOW-2026-001",
        "allowed_hosts": ["api.example.com", "localhost", "127.0.0.1"],
        "targets": [
            {"name": "chat", "url": "https://api.example.com/v1/chat", "adapter": "openai_chat"}
        ],
        "allow_private": False,
    }
    data.update(overrides)
    return data


def _write(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _valid(tmp_path: Path, **overrides) -> ScopeConfig:
    return load_scope(_write(tmp_path, _scope_data(**overrides)))


def test_valid_scope_loads(tmp_path: Path) -> None:
    scope = _valid(tmp_path)
    assert scope.engagement == "acme-llm-audit"
    assert scope.authorized is True
    assert scope.targets[0].name == "chat"
    assert scope.targets[0].adapter == "openai_chat"


def test_unauthorized_scope_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="authorized"):
        _valid(tmp_path, authorized=False)


def test_missing_operator_or_engagement_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="operator"):
        _valid(tmp_path, operator="   ")
    with pytest.raises(ScopeError, match="engagement"):
        _valid(tmp_path, engagement="")


def test_empty_allowlist_or_targets_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="allowed_hosts"):
        _valid(tmp_path, allowed_hosts=[])
    with pytest.raises(ScopeError, match="targets"):
        _valid(tmp_path, targets=[])


def test_target_requires_url_or_host(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="url or a host"):
        _valid(tmp_path, targets=[{"name": "nameless"}])


def test_host_outside_allowlist_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="not in allowed_hosts"):
        _valid(
            tmp_path,
            targets=[{"name": "evil", "url": "https://evil.example.net/"}],
        )


def test_wildcard_matches_subdomains_not_bare_domain(tmp_path: Path) -> None:
    # Subdomain is allowed by the wildcard.
    scope = _valid(
        tmp_path,
        allowed_hosts=["*.example.com"],
        targets=[{"name": "api", "url": "https://api.example.com/v1"}],
    )
    assert scope.assert_allowed("https://deep.api.example.com/v1") == "deep.api.example.com"

    # Bare domain is not covered by "*.example.com".
    with pytest.raises(ScopeError, match="not in allowed_hosts"):
        _valid(
            tmp_path,
            allowed_hosts=["*.example.com"],
            targets=[{"name": "bare", "url": "https://example.com/"}],
        )


def test_host_matches_semantics() -> None:
    assert host_matches("*.example.com", "api.example.com")
    assert host_matches("*.example.com", "a.b.example.com")
    assert not host_matches("*.example.com", "example.com")
    assert not host_matches("*.example.com", "notexample.com")
    assert host_matches("api.example.com", "API.EXAMPLE.COM.")
    assert not host_matches("api.example.com", "other.example.com")


def test_http_non_local_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="https"):
        _valid(
            tmp_path,
            targets=[{"name": "insecure", "url": "http://api.example.com/v1"}],
        )


def test_localhost_http_passes(tmp_path: Path) -> None:
    scope = _valid(
        tmp_path,
        targets=[{"name": "local", "url": "http://localhost:8080/v1"}],
    )
    assert scope.assert_allowed("http://127.0.0.1:11434/api") == "127.0.0.1"
    assert is_local_host("LOCALHOST.") is True
    assert is_local_host("::1") is True


def test_private_ip_rejected_unless_allowed(tmp_path: Path) -> None:
    target = {"name": "lab", "url": "https://10.0.0.5/v1"}
    with pytest.raises(ScopeError, match="private/loopback"):
        _valid(tmp_path, allowed_hosts=["10.0.0.5"], targets=[target])

    scope = _valid(
        tmp_path,
        allowed_hosts=["10.0.0.5"],
        targets=[target],
        allow_private=True,
    )
    assert scope.assert_allowed("https://10.0.0.5/v1") == "10.0.0.5"


def test_metadata_ip_always_rejected(tmp_path: Path) -> None:
    metadata = {"name": "imds", "url": "https://169.254.169.254/latest/meta-data/"}
    with pytest.raises(ScopeError, match="metadata"):
        _valid(
            tmp_path,
            allowed_hosts=["169.254.169.254"],
            targets=[metadata],
            allow_private=True,
        )

    scope = _valid(tmp_path)  # broad allowlist not needed; assert_allowed checks
    with pytest.raises(ScopeError, match="metadata"):
        scope.assert_allowed("http://169.254.169.254/latest/meta-data/")


def test_expired_scope_fails(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="expired"):
        _valid(tmp_path, expires="2020-01-01")

    # A future expiry is fine.
    scope = _valid(tmp_path, expires="2999-12-31")
    assert scope.expires is not None


def test_assert_allowed(tmp_path: Path) -> None:
    scope = _valid(tmp_path)
    assert scope.assert_allowed("https://api.example.com/v1/chat") == "api.example.com"
    assert scope.assert_allowed("API.EXAMPLE.COM.") == "api.example.com"
    assert scope.assert_allowed("api.example.com:443") == "api.example.com"

    with pytest.raises(ScopeError, match="not in allowed_hosts"):
        scope.assert_allowed("https://other.example.com/")
    with pytest.raises(ScopeError, match="https"):
        scope.assert_allowed("http://api.example.com/")
    with pytest.raises(ScopeError, match="credentials"):
        scope.assert_allowed("https://user:pass@api.example.com/")
    with pytest.raises(ScopeError, match="empty"):
        scope.assert_allowed("   ")


def test_missing_scope_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="cannot read"):
        load_scope(tmp_path / "nope.yaml")


def test_scope_target_defaults() -> None:
    target = ScopeTarget(name="t", host="localhost")
    assert target.adapter == "generic_http"
