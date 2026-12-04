"""Configuration loading for providers, budgets, and targets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .budget import BudgetConfig
from .errors import ConfigError
from .providers.base import ProviderConfig

REQUIRED_ROLES = ("attacker", "judge", "target")


class ProvidersSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")

    default_profile: str = "standard"
    profiles: dict[str, BudgetConfig] = Field(default_factory=dict)
    roles: dict[str, ProviderConfig]

    def role(self, name: str) -> ProviderConfig:
        if name in self.roles:
            return self.roles[name]
        if name == "planner" and "attacker" in self.roles:
            return self.roles["attacker"]
        raise ConfigError(f"no provider configured for role {name!r}")

    def budget(self, profile: str | None = None) -> BudgetConfig:
        name = profile or self.default_profile
        if name in self.profiles:
            return self.profiles[name]
        if self.profiles:
            raise ConfigError(
                f"unknown profile {name!r}; available: {', '.join(sorted(self.profiles))}"
            )
        return BudgetConfig()

    def validate_roles(self, roles: tuple[str, ...] = REQUIRED_ROLES) -> None:
        missing = [role for role in roles if role not in self.roles]
        if missing:
            raise ConfigError(f"missing provider roles: {', '.join(missing)}")


def _load_yaml(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {source}: {exc.strerror or exc}") from None
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"config {source} is not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"config {source} must contain a YAML mapping")
    return data


def load_providers(path: str | Path) -> ProvidersSettings:
    data = _load_yaml(path)
    try:
        settings = ProvidersSettings.model_validate(data)
    except Exception as exc:  # pydantic validation error
        raise ConfigError(f"invalid providers config {path}: {exc}") from None
    return settings


def load_pricing(path: str | Path | None) -> Any:
    from .budget import Pricing

    if path is None:
        return None
    return Pricing.from_yaml(path)
