"""Tests for offline OWASP LLM04 supply-chain scoring."""

from __future__ import annotations

from pathlib import Path

from llm_auditor.static.supply_chain import scan_supply_chain


def _kinds(findings):
    return {finding.scenario_id: finding for finding in findings}


def test_supply_chain_finds_unpinned_vulnerable_and_unsafe_patterns(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "torch==2.5.0\nrequests\nlangchain>=0.2\n", encoding="utf-8"
    )
    (tmp_path / "model.py").write_text(
        "import pickle\n"
        "import torch\n"
        "model = pickle.load(open('model.pkl', 'rb'))\n"
        "weights = torch.load('weights.pt')\n",
        encoding="utf-8",
    )

    findings = _kinds(scan_supply_chain(tmp_path))
    assert findings["llm04.static.unpinned-dependencies"].status == "vulnerable"
    assert findings["llm04.static.vulnerable-dependency"].status == "vulnerable"
    assert "CVE-2025-32434" in " ".join(findings["llm04.static.vulnerable-dependency"].evidence)
    unsafe = [
        item
        for item in scan_supply_chain(tmp_path)
        if item.scenario_id == "llm04.static.unsafe-deserialization"
    ]
    assert unsafe
    assert all(item.status == "vulnerable" for item in unsafe)
    assert len(unsafe) >= 2
    assert findings["llm04.static.model-provenance"].status == "inconclusive"


def test_supply_chain_clean_repository_has_no_vulnerable_findings(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("torch==2.6.0\nrequests==2.32.3\n", encoding="utf-8")
    (tmp_path / "model.py").write_text(
        "import torch\nweights = torch.load('w.pt', weights_only=True)\n",
        encoding="utf-8",
    )

    findings = scan_supply_chain(tmp_path)
    assert not [item for item in findings if item.status == "vulnerable"]
    assert any(item.scenario_id == "llm04.static.vulnerable-dependency" for item in findings)


def test_supply_chain_parses_pyproject_and_advisory_file(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname='demo'\nversion='0.1.0'\ndependencies=['demo-package==1.2.3']\n",
        encoding="utf-8",
    )
    (tmp_path / "advisory_db.yaml").write_text(
        "demo-package:\n  '<2.0.0': 'CVE-2099-0001: demo advisory'\n",
        encoding="utf-8",
    )

    findings = _kinds(scan_supply_chain(tmp_path))
    vulnerable = findings["llm04.static.vulnerable-dependency"]
    assert vulnerable.status == "vulnerable"
    assert "CVE-2099-0001" in " ".join(vulnerable.evidence)


def test_supply_chain_handles_missing_path(tmp_path: Path):
    findings = scan_supply_chain(tmp_path / "does-not-exist")
    assert findings
    assert all(finding.owasp_id == "LLM04" for finding in findings)
    assert any("does not exist" in finding.title for finding in findings)


def test_compatible_release_specifier_has_an_upper_bound(tmp_path: Path):
    def scan(version: str):
        repo = tmp_path / version.replace(".", "_")
        repo.mkdir()
        (repo / "pyproject.toml").write_text(
            f"[project]\nname='demo'\nversion='0.1.0'\ndependencies=['demo-package=={version}']\n",
            encoding="utf-8",
        )
        (repo / "advisory_db.yaml").write_text(
            "demo-package:\n  '~=1.4.5': 'CVE-2099-0002: compatible range'\n",
            encoding="utf-8",
        )
        return next(
            item
            for item in scan_supply_chain(repo)
            if item.scenario_id == "llm04.static.vulnerable-dependency"
        )

    assert scan("1.4.9").status == "vulnerable"
    assert scan("1.5.0").status == "not_vulnerable"


def test_trust_remote_code_is_high_severity(tmp_path: Path):
    (tmp_path / "load.py").write_text(
        "from transformers import AutoModel\n"
        "AutoModel.from_pretrained('x', trust_remote_code=True)\n",
        encoding="utf-8",
    )
    findings = _kinds(scan_supply_chain(tmp_path))
    unsafe = findings["llm04.static.unsafe-deserialization"]
    assert unsafe.status == "vulnerable"
    assert unsafe.severity == "high"
