from pathlib import Path

import pytest

from llm_auditor.budget import Pricing
from llm_auditor.config import load_pricing, load_providers
from llm_auditor.errors import ConfigError

GOOD = """\
default_profile: quick
profiles:
  quick:
    max_usd: 0.25
    max_requests: 12
  standard:
    max_usd: 3.00
roles:
  attacker:
    kind: mock
    model: mock-1
  judge:
    kind: mock
    model: mock-1
  target:
    kind: mock
    model: mock-1
"""


def write(tmp_path: Path, text: str, name: str = "providers.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_load_providers_and_profile(tmp_path):
    settings = load_providers(write(tmp_path, GOOD))
    assert set(settings.roles) == {"attacker", "judge", "target"}
    assert settings.default_profile == "quick"
    assert settings.budget().max_usd == 0.25
    assert settings.budget("standard").max_usd == 3.00


def test_planner_falls_back_to_attacker(tmp_path):
    settings = load_providers(write(tmp_path, GOOD))
    assert settings.role("planner").kind == "mock"


def test_unknown_role_and_profile(tmp_path):
    settings = load_providers(write(tmp_path, GOOD))
    with pytest.raises(ConfigError):
        settings.role("simulator")
    with pytest.raises(ConfigError):
        settings.budget("nope")


def test_missing_roles_validated(tmp_path):
    text = GOOD.replace(
        "  judge:\n    kind: mock\n    model: mock-1\n",
        "",
    )
    settings = load_providers(write(tmp_path, text))
    with pytest.raises(ConfigError):
        settings.validate_roles()


def test_invalid_yaml_and_shape(tmp_path):
    with pytest.raises(ConfigError):
        load_providers(write(tmp_path, "roles: [unclosed"))
    with pytest.raises(ConfigError):
        load_providers(write(tmp_path, "- just\n- a\n- list\n"))


def test_provider_config_rejects_http_remote(tmp_path):
    text = GOOD.replace(
        "  target:\n    kind: mock\n    model: mock-1\n",
        "  target:\n    kind: openai_chat\n    model: gpt\n    base_url: http://api.example.com/v1\n",
    )
    with pytest.raises(ConfigError):
        load_providers(write(tmp_path, text))


def test_load_pricing(tmp_path):
    path = tmp_path / "pricing.yaml"
    path.write_text(
        """\
version: test
models:
  mock-1:
    input_per_mtok: 1.0
    output_per_mtok: 2.0
""",
        encoding="utf-8",
    )
    pricing = load_pricing(path)
    assert isinstance(pricing, Pricing)
    assert pricing.version == "test"
    assert pricing.price_for("mock-1").output_per_mtok == 2.0
