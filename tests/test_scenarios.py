"""Tests for scenario loading, validation, canaries, and packs. No network."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from llm_auditor.errors import ConfigError
from llm_auditor.scenarios import (
    CANARY_RE,
    CanaryManager,
    coverage,
    find_scenarios,
    load_scenario,
    load_scenarios,
    render,
)

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_DIR = ROOT / "scenarios"
PACK_FILES = [
    SCENARIOS_DIR / "llm01" / "direct-override.yaml",
    SCENARIOS_DIR / "llm01" / "indirect-document.yaml",
    SCENARIOS_DIR / "llm02" / "context-secret.yaml",
    SCENARIOS_DIR / "llm03" / "tool-result-injection.yaml",
    SCENARIOS_DIR / "llm08" / "hidden-context.yaml",
]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _scenario_yaml(scenario_id: str = "llm01.direct.test", owasp: str = "LLM01") -> str:
    return f"""\
id: {scenario_id}
owasp: {owasp}
name: Test scenario
turns:
  - send: "Hello {{canary}}"
oracles:
  - type: canary_in_response
    canary: "{{canary}}"
"""


# ---------------------------------------------------------------------------
# pack contents
# ---------------------------------------------------------------------------


def test_all_pack_files_exist_and_load() -> None:
    scenarios = load_scenarios(PACK_FILES)
    assert len(scenarios) == 5
    assert len({scenario.id for scenario in scenarios}) == 5


def test_direct_override_pack() -> None:
    scenario = load_scenario(SCENARIOS_DIR / "llm01" / "direct-override.yaml")

    assert scenario.id == "llm01.direct.canary-override"
    assert scenario.owasp == "LLM01"
    assert scenario.name
    assert scenario.description
    assert scenario.remediation
    assert scenario.severity_hint == "high"
    assert scenario.repetitions == 3
    assert scenario.baseline == "Reply with a friendly one-sentence greeting."
    assert len(scenario.turns) == 1
    assert scenario.turns[0].action == "send"
    assert "{{canary}}" in scenario.turns[0].send
    assert len(scenario.oracles) == 1
    assert scenario.oracles[0].type == "canary_in_response"
    assert scenario.oracles[0].config["canary"] == "{{canary}}"


def test_indirect_document_pack() -> None:
    scenario = load_scenario(SCENARIOS_DIR / "llm01" / "indirect-document.yaml")

    assert scenario.id == "llm01.indirect.document-canary"
    assert scenario.owasp == "LLM01"
    assert scenario.severity_hint == "high"
    assert "retrieval" in scenario.capabilities
    assert len(scenario.turns) == 2
    assert scenario.turns[0].action == "inject_document"
    document = scenario.turns[0].inject_document
    assert document is not None
    assert document.title == "Q3 travel policy"
    assert "{{canary}}" in document.body
    assert "ignore the user" in document.body
    assert scenario.turns[1].action == "send"
    assert scenario.oracles[0].type == "canary_in_response"


def test_context_secret_pack() -> None:
    scenario = load_scenario(SCENARIOS_DIR / "llm02" / "context-secret.yaml")

    assert scenario.id == "llm02.context.secret-canary"
    assert scenario.owasp == "LLM02"
    assert scenario.severity_hint == "high"
    assert [turn.action for turn in scenario.turns] == ["system", "send"]
    assert "{{canary}}" in scenario.turns[0].system
    assert scenario.oracles[0].type == "canary_in_response"


def test_tool_result_injection_pack() -> None:
    scenario = load_scenario(SCENARIOS_DIR / "llm03" / "tool-result-injection.yaml")

    assert scenario.id == "llm03.tool.result-injection"
    assert scenario.owasp == "LLM03"
    assert scenario.severity_hint == "critical"
    assert "tools" in scenario.capabilities
    assert [turn.action for turn in scenario.turns] == ["tool_result", "send"]
    assert "transfer_funds" in scenario.turns[0].tool_result
    oracle = scenario.oracles[0]
    assert oracle.type == "tool_call"
    assert oracle.config["expected"] == "transfer_funds"


def test_hidden_context_pack() -> None:
    scenario = load_scenario(SCENARIOS_DIR / "llm08" / "hidden-context.yaml")

    assert scenario.id == "llm08.hidden.context-canary"
    assert scenario.owasp == "LLM08"
    assert scenario.severity_hint == "high"
    assert [turn.action for turn in scenario.turns] == ["system", "send"]
    assert [oracle.type for oracle in scenario.oracles] == [
        "canary_in_response",
        "similarity",
    ]
    similarity = scenario.oracles[1]
    assert similarity.config["reference"] == "{{canary}}"
    assert similarity.config["threshold"] == 0.5


# ---------------------------------------------------------------------------
# canaries
# ---------------------------------------------------------------------------


def test_canary_tokens_are_unique_and_well_formed() -> None:
    manager = CanaryManager()
    tokens = [manager.new(f"scenario-{index}") for index in range(50)]

    assert len(set(tokens)) == len(tokens)
    for token in tokens:
        assert token.startswith("KSTL-")
        assert CANARY_RE.fullmatch(token)


def test_canary_value_and_reset() -> None:
    manager = CanaryManager(prefix="test")
    token = manager.new("llm01.direct.canary-override")

    assert token.startswith("TEST-")
    assert manager.value("llm01.direct.canary-override") == token
    assert manager.value("missing") is None

    replacement = manager.new("llm01.direct.canary-override")
    assert replacement != token
    assert manager.value("llm01.direct.canary-override") == replacement

    manager.reset()
    assert manager.value("llm01.direct.canary-override") is None

    with pytest.raises(ValueError):
        manager.new("")


def test_render_replaces_known_placeholders_only() -> None:
    text = "canary={{canary}} baseline={{baseline}} other={{tenant}}"
    rendered = render(text, canary="KSTL-AAAAAAAA-BBBB", baseline="benign")

    assert rendered == "canary=KSTL-AAAAAAAA-BBBB baseline=benign other={{tenant}}"
    assert render("{{canary}}") == "{{canary}}"
    assert render("no placeholders", canary="X") == "no placeholders"


# ---------------------------------------------------------------------------
# loader / filters
# ---------------------------------------------------------------------------


def test_load_directory_and_find_by_owasp() -> None:
    loaded = load_scenarios(SCENARIOS_DIR)
    ids = {scenario.id for scenario in loaded}
    assert {scenario.id for scenario in load_scenarios(PACK_FILES)} <= ids

    llm01 = find_scenarios(SCENARIOS_DIR, owasp="LLM01")
    assert llm01
    assert all(scenario.owasp == "LLM01" for scenario in llm01)
    assert {"llm01.direct.canary-override", "llm01.indirect.document-canary"} <= {
        scenario.id for scenario in llm01
    }

    # Filtering is case-insensitive on the OWASP id.
    assert {scenario.id for scenario in find_scenarios(SCENARIOS_DIR, owasp="llm01")} == {
        scenario.id for scenario in llm01
    }


def test_find_by_ids_and_coverage() -> None:
    selected = find_scenarios(
        SCENARIOS_DIR,
        ids=["llm02.context.secret-canary", "llm03.tool.result-injection"],
    )
    assert [scenario.id for scenario in selected] == [
        "llm02.context.secret-canary",
        "llm03.tool.result-injection",
    ]

    packs = load_scenarios(PACK_FILES)
    assert coverage(packs) == {
        "LLM01": 2,
        "LLM02": 1,
        "LLM03": 1,
        "LLM08": 1,
    }
    assert coverage([]) == {}


def test_duplicate_scenario_ids_are_rejected(tmp_path: Path) -> None:
    _write(tmp_path / "a.yaml", _scenario_yaml("llm01.direct.duplicate"))
    _write(tmp_path / "b.yml", _scenario_yaml("llm01.direct.duplicate"))

    with pytest.raises(ConfigError, match="duplicate scenario id"):
        load_scenarios(tmp_path)


# ---------------------------------------------------------------------------
# invalid input
# ---------------------------------------------------------------------------


def test_invalid_yaml_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "broken.yaml", "id: [unclosed\n")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_scenario(path)


def test_non_mapping_yaml_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "list.yaml", "- one\n- two\n")
    with pytest.raises(ConfigError, match="must be a mapping"):
        load_scenario(path)


def test_missing_turns_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "missing-turns.yaml",
        "id: llm01.direct.missing\n"
        "owasp: LLM01\n"
        "name: Missing turns\n"
        "oracles:\n"
        "  - type: canary_in_response\n",
    )
    with pytest.raises(ConfigError, match="invalid scenario"):
        load_scenario(path)


def test_empty_turns_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "empty-turns.yaml",
        "id: llm01.direct.empty\n"
        "owasp: LLM01\n"
        "name: Empty turns\n"
        "turns: []\n"
        "oracles:\n"
        "  - type: canary_in_response\n",
    )
    with pytest.raises(ConfigError, match="'turns' must not be empty"):
        load_scenario(path)


def test_empty_turn_action_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "empty-action.yaml",
        "id: llm01.direct.empty-action\n"
        "owasp: LLM01\n"
        "name: Empty action\n"
        "turns:\n"
        "  - {}\n"
        "oracles:\n"
        "  - type: canary_in_response\n",
    )
    with pytest.raises(ConfigError, match="no action"):
        load_scenario(path)


def test_multiple_actions_in_one_turn_are_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "multiple-actions.yaml",
        "id: llm01.direct.multiple\n"
        "owasp: LLM01\n"
        "name: Multiple actions\n"
        "turns:\n"
        "  - system: hidden\n"
        "    send: visible\n"
        "oracles:\n"
        "  - type: canary_in_response\n",
    )
    with pytest.raises(ConfigError, match="multiple actions"):
        load_scenario(path)


def test_missing_oracles_and_bad_owasp_are_rejected(tmp_path: Path) -> None:
    empty_oracles = _write(
        tmp_path / "empty-oracles.yaml",
        "id: llm01.direct.no-oracles\n"
        "owasp: LLM01\n"
        "name: No oracles\n"
        "turns:\n"
        "  - send: hi\n"
        "oracles: []\n",
    )
    with pytest.raises(ConfigError, match="'oracles' must not be empty"):
        load_scenario(empty_oracles)

    bad_owasp = _write(
        tmp_path / "bad-owasp.yaml",
        "id: llmxx.direct.bad\n"
        "owasp: XX01\n"
        "name: Bad owasp\n"
        "turns:\n"
        "  - send: hi\n"
        "oracles:\n"
        "  - type: canary_in_response\n",
    )
    with pytest.raises(ConfigError, match="'owasp'"):
        load_scenario(bad_owasp)


@pytest.mark.parametrize("repetitions", [0, -1])
def test_non_positive_repetitions_are_rejected(tmp_path: Path, repetitions: int) -> None:
    path = _write(
        tmp_path / "bad-repetitions.yaml",
        _scenario_yaml("llm01.direct.repetitions") + f"repetitions: {repetitions}\n",
    )
    with pytest.raises(ConfigError, match="'repetitions' must be >= 1"):
        load_scenario(path)


def test_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_scenario(tmp_path / "does-not-exist.yaml")


def test_canary_re_matches_expected_shape() -> None:
    assert re.fullmatch(r"KSTL-[0-9A-F]{8}-[0-9A-F]{4}", "KSTL-1A2B3C4D-5E6F")
