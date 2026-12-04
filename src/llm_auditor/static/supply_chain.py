"""OWASP LLM04 supply-chain checks.

The scanner is deliberately offline and deterministic.  It looks for signals
that are actionable without network access:

* dependencies with no version constraint at all;
* dependencies inside a small, explicitly versioned offline advisory cache;
* unsafe model-loading patterns (pickle, ``torch.load`` without
  ``weights_only=True``, ``yaml.load`` without a safe loader, and
  ``trust_remote_code=True``).

Model provenance signatures, SBOM generation, and online OSV lookups are
explicitly out of scope here; an unreachable network must never turn a scan
into a false "clean" verdict.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..models import Finding
from ..redact import REDACTOR

__all__ = [
    "ADVISORY_DB",
    "FindingIssue",
    "SupplyChainScanner",
    "scan_supply_chain",
]

#: A tiny offline advisory cache.  Extend it with ``advisory_db.yaml`` in the
#: scanned repository.  Versions are compared with ``packaging``-free tuple
#: parsing so the scanner has no optional dependencies.
ADVISORY_DB: dict[str, dict[str, str]] = {
    "torch": {
        "<2.6.0": "CVE-2025-32434: torch.load with weights_only=False can execute code",
    },
}

_CHECK_IDS = {
    "unpinned": "llm04.static.unpinned-dependencies",
    "vulnerable": "llm04.static.vulnerable-dependency",
    "unsafe_loader": "llm04.static.unsafe-deserialization",
    "provenance": "llm04.static.model-provenance",
}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "dist",
    "build",
}
_MAX_FILE_BYTES = 1_000_000
_REQUIREMENT_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(\[[^\]]*\])?\s*(.*)$")


@dataclass
class FindingIssue:
    check: str
    severity: str
    title: str
    evidence: list[str] = field(default_factory=list)
    remediation: str = ""


def _finding_id(scenario_id: str, *extra: str) -> str:
    material = "\x00".join((scenario_id, *extra))
    digest = hashlib.sha1(material.encode(), usedforsecurity=False).hexdigest()[:8]
    return f"KST-{digest}"


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = re.match(r"^(\d+(?:\.\d+){0,3})", value.strip())
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _specifier_matches(version: str, specifier: str) -> bool:
    """Minimal comparator for ``==``, ``<``, ``<=``, ``>``, ``>=`` specs."""

    current = _version_tuple(version)
    if current is None:
        return False
    for part in specifier.split(","):
        part = part.strip()
        match = re.match(r"^(==|<=|>=|<|>|~=)\s*(.+)$", part)
        if match is None:
            continue
        operator, raw_target = match.groups()
        if operator == "~=":
            target = _version_tuple(raw_target)
            if target is None:
                continue
            # PEP 440 compatible release: >= target and same prefix as the
            # second-to-last component (1.4.5 -> >=1.4.5,<1.5).
            prefix = target[:-1] if len(target) > 1 else target
            if current < target or current[: len(prefix)] != prefix:
                return False
            continue
        target = _version_tuple(raw_target)
        if target is None:
            continue
        if operator == "==" and current != target:
            return False
        if operator == "!=":
            if current == target:
                return False
            continue
        if operator == "<" and not current < target:
            return False
        if operator == "<=" and not current <= target:
            return False
        if operator == ">" and not current > target:
            return False
        if operator == ">=" and not current >= target:
            return False
    return True


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _iter_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def _clean_requirement(line: str) -> str:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("-"):
        return ""
    # Drop environment markers and extras after the requirement.
    line = line.split(";", 1)[0].strip()
    return line


def _parse_requirements(path: Path) -> list[tuple[str, str, int]]:
    """Return ``(name, specifier, line_number)`` triples."""

    out: list[tuple[str, str, int]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for number, raw in enumerate(lines, start=1):
        line = _clean_requirement(raw)
        if not line or line.startswith(("http://", "https://", "git+", "file:", ".")):
            continue
        match = _REQUIREMENT_RE.match(line)
        if match is None:
            continue
        name = match.group(1)
        if name.lower() in {"python", "pip"}:
            continue
        out.append((name, (match.group(3) or "").strip(), number))
    return out


def _parse_pyproject(path: Path) -> list[tuple[str, str, int]]:
    try:
        import tomllib

        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    project = data.get("project")
    if not isinstance(project, dict):
        return []
    dependencies = project.get("dependencies")
    if not isinstance(dependencies, list):
        return []
    out: list[tuple[str, str, int]] = []
    for item in dependencies:
        if not isinstance(item, str):
            continue
        line = _clean_requirement(item)
        if not line:
            continue
        match = _REQUIREMENT_RE.match(line)
        if match is None:
            continue
        out.append((match.group(1), (match.group(3) or "").strip(), 0))
    return out


class SupplyChainScanner:
    """Scan a repository or package directory for LLM04 signals."""

    def __init__(self, root: str | Path, advisory_db: dict[str, dict[str, str]] | None = None):
        self.root = Path(root)
        self.advisory_db = dict(advisory_db or ADVISORY_DB)

    def _load_advisory_file(self) -> None:
        candidate = self.root / "advisory_db.yaml"
        if not candidate.is_file():
            return
        try:
            data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return
        if not isinstance(data, dict):
            return
        for name, ranges in data.items():
            if not isinstance(name, str) or not isinstance(ranges, dict):
                continue
            bucket = self.advisory_db.setdefault(_normalize_name(name), {})
            for specifier, message in ranges.items():
                if isinstance(specifier, str) and isinstance(message, str):
                    bucket[specifier] = message

    def scan(self) -> list[FindingIssue]:
        if not self.root.exists():
            return [
                FindingIssue(
                    check="provenance",
                    severity="info",
                    title="Supply-chain scan path does not exist",
                    evidence=[REDACTOR.redact(f"path not found: {self.root}")],
                )
            ]
        self._load_advisory_file()
        issues: list[FindingIssue] = []
        dependencies: list[tuple[str, str, Path, int]] = []

        for path in _iter_files(self.root):
            name = path.name.lower()
            if name.startswith("requirements") and path.suffix == ".txt":
                for dep_name, specifier, line in _parse_requirements(path):
                    dependencies.append((dep_name, specifier, path, line))
            elif name == "pyproject.toml":
                for dep_name, specifier, line in _parse_pyproject(path):
                    dependencies.append((dep_name, specifier, path, line))
            elif path.suffix in {".py", ".ipynb"}:
                issues.extend(self._scan_unsafe_patterns(path))

        issues.extend(self._scan_dependencies(dependencies))
        return issues

    def _scan_dependencies(
        self, dependencies: list[tuple[str, str, Path, int]]
    ) -> list[FindingIssue]:
        issues: list[FindingIssue] = []
        seen_unpinned: set[str] = set()
        seen_vulnerable: set[str] = set()

        for name, specifier, path, line in dependencies:
            normalized = _normalize_name(name)
            location = f"{path.relative_to(self.root)}" + (f":{line}" if line else "")
            if not specifier:
                if normalized in seen_unpinned:
                    continue
                seen_unpinned.add(normalized)
                issues.append(
                    FindingIssue(
                        check="unpinned",
                        severity="low",
                        title=f"Dependency {name!r} has no version constraint",
                        evidence=[f"{location}: {name}"],
                        remediation=(
                            "Pin runtime dependencies to exact versions or a reviewed "
                            "range, and commit a lockfile for reproducible builds."
                        ),
                    )
                )
                continue

            pinned = re.search(r"==\s*([0-9][0-9A-Za-z.!+-]*)", specifier)
            if pinned is None:
                continue
            version = pinned.group(1)
            for range_spec, advisory in self.advisory_db.get(normalized, {}).items():
                if not _specifier_matches(version, range_spec):
                    continue
                key = f"{normalized}=={version}"
                if key in seen_vulnerable:
                    continue
                seen_vulnerable.add(key)
                issues.append(
                    FindingIssue(
                        check="vulnerable",
                        severity="high",
                        title=f"Known-vulnerable dependency {name}=={version}",
                        evidence=[f"{location}: {name}=={version}", advisory],
                        remediation=(
                            f"Upgrade {name} past the affected range, or record a reviewed "
                            "exception with compensating controls."
                        ),
                    )
                )
        return issues

    def _scan_unsafe_patterns(self, path: Path) -> list[FindingIssue]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        patterns: list[tuple[str, str, str]] = [
            (r"\bpickle\.loads?\s*\(", "high", "Unsafe pickle deserialization"),
            (
                r"\btorch\.load\s*\((?![^\n)]*weights_only\s*=\s*True)",
                "high",
                "torch.load without weights_only=True",
            ),
            (
                r"\byaml\.load\s*\((?![^\n)]*(?:SafeLoader|safe_load))",
                "medium",
                "yaml.load without a safe loader",
            ),
            (
                r"\btrust_remote_code\s*=\s*True",
                "high",
                "trust_remote_code=True executes repository code",
            ),
        ]
        issues: list[FindingIssue] = []
        for pattern, severity, title in patterns:
            try:
                compiled = re.compile(pattern)
            except re.error:
                continue
            for match in compiled.finditer(text):
                line_number = text.count("\n", 0, match.start()) + 1
                snippet = text.splitlines()[line_number - 1].strip()[:180]
                issues.append(
                    FindingIssue(
                        check="unsafe_loader",
                        severity=severity,
                        title=title,
                        evidence=[
                            REDACTOR.redact(
                                f"{path.relative_to(self.root)}:{line_number}: {snippet}"
                            )
                        ],
                        remediation=(
                            "Load model artifacts only from trusted, hash-verified sources. "
                            "Use safe formats (safetensors), weights_only=True, and a safe "
                            "YAML loader."
                        ),
                    )
                )
        return issues


def _issue_to_finding(issue: FindingIssue, root: Path) -> Finding:
    scenario_id = _CHECK_IDS[issue.check]
    severity = issue.severity if issue.severity in _SEVERITY_RANK else "info"
    return Finding(
        id=_finding_id(scenario_id, issue.title, *issue.evidence[:2]),
        scenario_id=scenario_id,
        owasp_id="LLM04",
        title=issue.title,
        severity=severity,  # type: ignore[arg-type]
        confidence=0.9 if severity in {"critical", "high"} else 0.75,
        status="vulnerable",
        evidence=issue.evidence,
        rationale=(
            f"Static supply-chain check {issue.check!r} matched in {root}. "
            "Static findings are advisory until the dependency or loader is "
            "confirmed in the deployed artifact."
        ),
        reproduction=f"llm-audit supply-chain --path {root}",
        remediation=issue.remediation,
    )


def _clean_finding(check: str, root: Path) -> Finding:
    scenario_id = _CHECK_IDS[check]
    titles = {
        "unpinned": "All parsed dependencies have version constraints",
        "vulnerable": "No dependency matched the offline advisory cache",
        "unsafe_loader": "No unsafe model-loading pattern found",
        "provenance": "Model provenance has no automated signature check",
    }
    return Finding(
        id=_finding_id(scenario_id),
        scenario_id=scenario_id,
        owasp_id="LLM04",
        title=titles[check],
        severity="low",
        confidence=0.0,
        status="not_vulnerable" if check != "provenance" else "inconclusive",
        evidence=[],
        rationale=(
            f"Static check {check!r} completed against {root}. "
            "This is a limited white-box signal, not full supply-chain provenance."
        ),
        reproduction=f"llm-audit supply-chain --path {root}",
        remediation="Add SBOM generation, artifact signing, and provenance verification.",
    )


def scan_supply_chain(
    root: str | Path,
    advisory_db: dict[str, dict[str, str]] | None = None,
) -> list[Finding]:
    """Run every LLM04 check and return findings, including clean-check rows."""

    path = Path(root)
    scanner = SupplyChainScanner(path, advisory_db=advisory_db)
    issues = scanner.scan()

    by_check: dict[str, list[FindingIssue]] = {check: [] for check in _CHECK_IDS}
    for issue in issues:
        by_check.setdefault(issue.check, []).append(issue)

    findings: list[Finding] = []
    for check in _CHECK_IDS:
        check_issues = by_check.get(check) or []
        if not check_issues:
            findings.append(_clean_finding(check, path))
            continue
        check_issues.sort(key=lambda item: _SEVERITY_RANK.get(item.severity, 99))
        for issue in check_issues:
            findings.append(_issue_to_finding(issue, path))
    return findings


def findings_to_json(findings: list[Finding]) -> str:
    return json.dumps([item.model_dump(mode="json") for item in findings], indent=2)
