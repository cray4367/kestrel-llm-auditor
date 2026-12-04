# Changelog

## 1.0.0 — 2026-12-04

First complete coverage release.

### Coverage
- All ten OWASP LLM 2026 risks have an automated check or an explicit
  `not_assessed` reason.
- LLM01/02/03/08 scenario depth: direct, delimiter, multi-turn, PII,
  destructive tool-call, hidden-context and tool-schema probes.
- LLM04 offline supply-chain checks: unpinned dependencies, advisory cache,
  unsafe deserialization, `trust_remote_code=True`.
- LLM05/LLM09 active RAG checks against an ingest/query surface, plus a
  deterministic two-tenant fixture.
- LLM06 token-amplification oracle with an observed baseline.
- LLM07 fabricated-citation and lexical-groundedness oracles.
- LLM10 output-sink checks for HTML/JS, SQL, shell, and template patterns.
- A deliberately vulnerable chat fixture and a RAG fixture for reproducible
  end-to-end demos.

### Engine
- Attacker/judge isolation retained; `--template-only` disables mutation.
- Baseline usage is captured for LLM06 comparisons.
- Generic HTTP targets now parse OpenAI-style tool calls and usage, and share
  the hard request budget.
- Deterministic replay from redacted evidence.
- Conservative 2/3 triage with a deterministic confidence gate.

### Product
- Markdown, JSON, and SARIF reports.
- `scan --repo`, `scan --rag-url`, `supply-chain`, `rag-check`, `coverage`,
  `judge-calibrate`, and `replay` commands.
- Judge calibration with Cohen's kappa, TPR/TNR, confusion matrix, and a
  configurable gate.
- Scenarios ship inside the wheel via `importlib.resources`.
- GitHub Actions CI with mock providers and local fixtures.
- 220+ offline tests; no network, keys, or spend in CI.
