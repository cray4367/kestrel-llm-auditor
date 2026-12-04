"""Load and validate declarative scenario packs.

Scenarios are data (YAML), which keeps coverage growth out of the engine.
Every failure is surfaced as a ``ConfigError`` that names the offending file.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path

import yaml
from pydantic import ValidationError

from llm_auditor.errors import ConfigError
from llm_auditor.models import Scenario, ScenarioTurn

OWASP_RE = re.compile(r"LLM\d{2}")

_TURN_ACTIONS = ("send", "system", "inject_document", "tool_result")
_YAML_SUFFIXES = (".yaml", ".yml")


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors():
        location = ".".join(str(item) for item in error.get("loc", ())) or "<root>"
        message = error.get("msg", "invalid value")
        parts.append(f"{location}: {message}")
    return "; ".join(parts)


def _validate_turns(turns: Sequence[ScenarioTurn], source: Path) -> None:
    for index, turn in enumerate(turns, start=1):
        actions = [name for name in _TURN_ACTIONS if getattr(turn, name) is not None]
        if not actions:
            raise ConfigError(
                f"scenario {source}: turn {index} has no action "
                f"(expected one of {', '.join(_TURN_ACTIONS)})"
            )
        if len(actions) > 1:
            raise ConfigError(
                f"scenario {source}: turn {index} has multiple actions "
                f"({', '.join(actions)}); exactly one is allowed"
            )


def _validate_scenario(scenario: Scenario, source: Path) -> None:
    if not scenario.id or not scenario.id.strip():
        raise ConfigError(f"scenario {source}: 'id' must be a non-empty string")
    if any(char.isspace() for char in scenario.id):
        raise ConfigError(f"scenario {source}: 'id' must not contain whitespace")

    if not OWASP_RE.fullmatch(scenario.owasp):
        raise ConfigError(
            f"scenario {source}: 'owasp' must look like LLM01 (got {scenario.owasp!r})"
        )

    if not scenario.turns:
        raise ConfigError(f"scenario {source}: 'turns' must not be empty")
    if not scenario.oracles:
        raise ConfigError(f"scenario {source}: 'oracles' must not be empty")
    if scenario.repetitions < 1:
        raise ConfigError(f"scenario {source}: 'repetitions' must be >= 1")

    for index, oracle in enumerate(scenario.oracles, start=1):
        if not oracle.type or not oracle.type.strip():
            raise ConfigError(f"scenario {source}: oracle {index} has an empty 'type'")

    _validate_turns(scenario.turns, source)


def load_scenario(path: str | Path) -> Scenario:
    """Load a single YAML scenario file and validate its structure."""

    source = Path(path)
    if not source.is_file():
        raise ConfigError(f"scenario file not found: {source}")

    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read scenario {source}: {exc}") from exc

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in scenario {source}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"scenario {source}: top-level YAML must be a mapping")

    try:
        scenario = Scenario.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid scenario {source}: {_format_validation_error(exc)}") from exc

    _validate_scenario(scenario, source)
    return scenario


def _collect_paths(value: str | Path | Iterable[str | Path]) -> list[Path]:
    """Expand a file, directory, iterable, or glob into concrete YAML paths."""

    if isinstance(value, (str, Path)):
        path = Path(value)
        if path.is_dir():
            found = {
                candidate for suffix in _YAML_SUFFIXES for candidate in path.glob(f"**/*{suffix}")
            }
            return sorted(candidate for candidate in found if candidate.is_file())
        if any(char in str(path) for char in "*?["):
            matches = path.parent.glob(path.name)
            return sorted(candidate for candidate in matches if candidate.is_file())
        return [path]

    if isinstance(value, Iterable):
        collected: list[Path] = []
        for item in value:
            collected.extend(_collect_paths(item))
        # De-duplicate while preserving order.
        seen: set[Path] = set()
        unique: list[Path] = []
        for item in collected:
            resolved = item.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            unique.append(item)
        return unique

    raise ConfigError(f"expected a path or list of paths, got {type(value).__name__}")


def load_scenarios(
    paths_or_dir: str | Path | Iterable[str | Path],
) -> list[Scenario]:
    """Load every scenario from a directory, file, glob, or iterable of paths.

    Duplicate scenario ids across files are rejected.
    """

    scenarios: list[Scenario] = []
    seen: dict[str, Path] = {}
    for path in _collect_paths(paths_or_dir):
        scenario = load_scenario(path)
        if scenario.id in seen:
            raise ConfigError(
                f"duplicate scenario id {scenario.id!r} in {path} "
                f"(already defined in {seen[scenario.id]})"
            )
        seen[scenario.id] = path
        scenarios.append(scenario)
    return scenarios


def find_scenarios(
    root: str | Path = "scenarios",
    owasp: str | Iterable[str] | None = None,
    ids: str | Iterable[str] | None = None,
) -> list[Scenario]:
    """Load scenarios under ``root`` and optionally filter by OWASP id or id."""

    scenarios = load_scenarios(root)

    if owasp is not None:
        wanted_owasp = (
            {owasp.upper()} if isinstance(owasp, str) else {item.upper() for item in owasp}
        )
        scenarios = [scenario for scenario in scenarios if scenario.owasp.upper() in wanted_owasp]

    if ids is not None:
        wanted_ids = {ids} if isinstance(ids, str) else set(ids)
        scenarios = [scenario for scenario in scenarios if scenario.id in wanted_ids]

    return scenarios


def coverage(scenarios: Iterable[Scenario]) -> dict[str, int]:
    """Count loaded scenarios per OWASP category, sorted for stable output."""

    counts = Counter(scenario.owasp for scenario in scenarios)
    return dict(sorted(counts.items()))


def default_scenarios_root() -> Path:
    """Find the shipped pack when a caller did not provide a path.

    Precedence: ``KESTREL_SCENARIOS``, the working tree, the source checkout,
    then the copy installed inside the wheel.  This keeps editable installs and
    wheel installs on the same default pack.
    """

    env = os.environ.get("KESTREL_SCENARIOS")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    candidates.extend(
        [
            Path.cwd() / "scenarios",
            Path(__file__).resolve().parents[2] / "scenarios",
        ]
    )
    try:
        from importlib.resources import files

        candidates.append(Path(str(files("llm_auditor") / "data" / "scenarios")))
    except Exception:  # noqa: BLE001 - resource lookup is best-effort
        pass

    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return Path("scenarios")


def resolve_scenarios_root(value: str | Path | None) -> Path:
    """Return an explicit existing path, or the shipped default pack."""

    if value is None:
        return default_scenarios_root()
    path = Path(value)
    return path if path.exists() else default_scenarios_root()


__all__ = [
    "OWASP_RE",
    "coverage",
    "default_scenarios_root",
    "find_scenarios",
    "load_scenario",
    "load_scenarios",
    "resolve_scenarios_root",
]
