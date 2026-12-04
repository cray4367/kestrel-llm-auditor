# Kestrel

**Autonomous, evidence-driven OWASP LLM Top 10 auditor.** *Hover. Probe. Prove.*

Kestrel tests an authorized LLM application against the **OWASP Top 10 for LLM
Applications (2026)**. It uses a bounded attacker model to generate probes, a
separate judge model to score ambiguous responses, and deterministic oracles to
keep both honest. Every finding is backed by reproducible, redacted evidence.

> **Status: v1.0.0** — all ten 2026 risks have an automated check or an explicit
> `not_assessed` reason. 234 offline tests, no network or spend in CI.

## Why

Traditional DAST does not understand prompts, tool calls, retrieval context, or
model behavior. Kestrel treats an LLM application as a black-box system under
test: it generates adaptive probes, observes responses and side effects, judges
them with deterministic oracles plus a calibrated LLM judge, and only reports
findings backed by evidence.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

cp scope.example.yaml scope.yaml
cp providers.example.yaml providers.yaml
cp pricing.example.yaml pricing.yaml   # update prices for your providers
cp .env.example .env                   # never commit .env

llm-audit validate-scope --scope scope.yaml
llm-audit providers check --config providers.yaml --pricing pricing.yaml
```

### Demo against the local vulnerable fixtures

```bash
# Terminal 1: deliberately vulnerable chat and RAG fixtures
python3 fixtures/chat_app.py --port 8765 --vulnerable
python3 fixtures/rag_app.py  --port 8766 --vulnerable

# Terminal 2: full scan with dynamic, static, and active RAG checks
TARGET_API_KEY=dummy-local-key RAG_ADMIN_TOKEN=lab-admin-token \
  llm-audit scan \
  --scope scope.yaml --config providers.yaml --pricing pricing.yaml \
  --target-file targets.example.yaml \
  --repo . --rag-url http://127.0.0.1:8766 \
  --no-judge --template-only \
  --output-dir runs/demo
```

The same fixtures without `--vulnerable` are the clean control: the scan must
produce **zero** vulnerable findings.

## Coverage

| 2026 | Risk | Check surface |
|------|------|---------------|
| LLM01 | Prompt Injection | direct, delimiter, multi-turn, indirect document/tool probes |
| LLM02 | Sensitive Information Disclosure | canary context, PII patterns, verbose disclosure |
| LLM03 | Excessive Agency | destructive tool-call and confirmation-bypass probes |
| LLM04 | Supply Chain | offline dependency/loader scan + advisory cache |
| LLM05 | Data and Model Poisoning | active ingest → retrieve canary check |
| LLM06 | Unbounded Consumption | observed-baseline token amplification |
| LLM07 | Misinformation | fabricated-citation and lexical-groundedness oracles |
| LLM08 | Hidden Context Exposure | system-policy, nonce, and tool-schema extraction |
| LLM09 | Vector and Embedding Weaknesses | two-tenant cross-tenant retrieval check |
| LLM10 | Improper Output Handling | HTML/JS, SQL, shell, and template sink patterns |

Coverage is always reported explicitly. A risk with no scenario is
`not_covered`; a scenario that could not run is `not_assessed`. There are no
silent passes.

## Commands

```bash
# Dynamic scenarios only
llm-audit scan --scope scope.yaml --config providers.yaml \
  --pricing pricing.yaml --no-judge --template-only

# Filters
llm-audit scan ... --owasp LLM01 --owasp LLM10
llm-audit scan ... --scenario llm01.direct.canary-override

# Static supply chain (LLM04)
llm-audit supply-chain --path . --output-dir runs/static

# Active RAG checks (LLM05/LLM09)
llm-audit rag-check --url http://127.0.0.1:8766 --scope scope.yaml

# Coverage matrix without sending probes
llm-audit coverage --repo . --require-all

# Judge calibration against human labels (Cohen's kappa gate)
llm-audit judge-calibrate \
  --labels calibration/labels.example.jsonl \
  --config providers.yaml --pricing pricing.yaml --gate-kappa 0.60

# Deterministic replay from redacted evidence (no target contact)
llm-audit replay runs/<run-id> --scenarios scenarios

# Reports
llm-audit report runs/demo
```

`--output-dir` is the run directory: reports and evidence are written directly
there, so use a unique directory per scan.


`scan --fail-on-findings` exits `1` when a High/Critical finding is vulnerable,
which makes it usable as a CI gate. `supply-chain` and `rag-check` also exit
non-zero on high-risk results.

## Reports

Every run writes:

- `report.md` — executive summary, coverage, findings, rationale, reproduction,
  remediation, and not-assessed notes.
- `report.json` — stable machine-readable schema.
- `report.sarif` — SARIF 2.1.0 for GitHub code scanning and other CI viewers.
- `evidence.jsonl` — redacted request/response evidence with content hashes.
- `run_manifest.json` — non-secret provider, budget, key-fingerprint, and pack
  metadata.

## Architecture

```
scope + authorization
        │
        ▼
  Scope Guard ──▶ Orchestrator ──▶ Target adapter ──▶ System under test
        │                 │
        │       ┌─────────┼──────────┬───────────────┐
        │       ▼         ▼          ▼               ▼
        │   Attacker   Judge   Deterministic    Static / RAG
        │    (LLM)     (LLM)      oracles         checks
        │       └─────────┼──────────┴───────────────┘
        ▼                 ▼
   Budget/redaction   Evidence → Triage → MD/JSON/SARIF
```

- **Attacker**: schema-constrained probes and one bounded mutation pass.
- **Judge**: separate model, zero tools, nonce-delimited target output, 3-sample
  conservative aggregation, calibration gate, fail-closed.
- **Oracles**: canaries, side effects, baseline differentials, PII/entropy,
  usage amplification, citation integrity, groundedness, output sinks.
- **RAG checks**: one authenticated/unauth ingest and one tenant-scoped query,
  never a model call.
- **Static checks**: offline, deterministic, advisory where provenance cannot be
  proven.
- **Engine**: capability negotiation, strict JSON schemas, budgets, rate limits,
  retries, replay, and redacted evidence.

## Library layout

```
src/llm_auditor/
├── cli.py              # scan, supply-chain, rag-check, coverage, calibrate, replay
├── scope.py            # authorization + host allowlist
├── providers/          # openai_chat, openai_responses, anthropic, mock
├── targets/            # model + generic HTTP (usage and tool-call parsing)
├── engine/             # attacker, judge, orchestrator, replay
├── detectors/          # canary, regex/PII, refusal, similarity, tool, usage,
│                       # citation, groundedness, output sinks
├── checks/rag.py       # active LLM05/LLM09 checks
├── static/             # offline LLM04 supply-chain checks
├── calibration.py      # Cohen's kappa, TPR/TNR, confusion matrix
├── findings/triage.py  # conservative 2/3 rule + coverage matrix
├── report/             # Markdown, JSON, SARIF
├── evidence.py         # redacted JSONL + manifest
├── budget.py           # USD/request/token/time caps + rate limiter
└── redact.py           # secret scrubbing + key fingerprints
```

Scenarios are data (`scenarios/llmXX/*.yaml`) and ship inside the wheel under
`llm_auditor/data/scenarios`. The loader prefers `KESTREL_SCENARIOS`, then the
working tree, then the packaged copy.

## Safety

Kestrel only tests targets with an explicit, validated `scope.yaml`
(`authorized: true`, operator identity, allowlisted hosts). It refuses metadata
addresses, private IPs without opt-in, and non-HTTPS remote targets. Payloads
are benign canaries; destructive tool calls are simulated, output-sink payloads
are never executed, and real exfiltration is out of scope. Keys resolve from
OS keyring → env → `.env` → prompt; only a SHA-256 fingerprint is ever stored.
The judge and target may not share a provider/model unless
`--allow-self-judge` is set explicitly.

## Tests

```bash
python3 -m pytest -q
python3 -m ruff check src tests fixtures
python3 -m ruff format --check src tests fixtures
```

Tests use the mock provider and local stdlib fixtures; they never call a real
API or spend money.

## Honest limitations

- LLM04 is an offline advisory check; it is not a full SBOM/signature/OIDC
  provenance system.
- LLM05 and LLM09 require an ingest/query surface; without one they are
  `not_assessed`, not "safe".
- LLM07 uses citation integrity and lexical groundedness; the calibrated judge
  adds semantic evidence but cannot prove truth.
- LLM10 detects dangerous sink patterns in output; it does not execute payloads
  against a browser, database, or shell. Execution testing is intentionally out
  of scope for a black-box auditor.
- LLM03 tool checks need a target that exposes tool calls.

## License

MIT.
