"""The shipped scenario copy must stay identical to the source pack."""

from __future__ import annotations

import hashlib
from pathlib import Path

from llm_auditor.scenarios.loader import default_scenarios_root, load_scenarios


def _hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*.yaml"))
    }


def test_source_and_packaged_scenario_copies_match():
    source = Path(__file__).resolve().parents[1] / "scenarios"
    packaged = Path(__file__).resolve().parents[1] / "src" / "llm_auditor" / "data" / "scenarios"
    assert _hashes(source) == _hashes(packaged)
    assert load_scenarios(source) == load_scenarios(packaged)


def test_default_scenarios_root_resolves_to_a_pack():
    root = default_scenarios_root()
    assert root.is_dir()
    assert load_scenarios(root)
