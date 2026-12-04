# Kestrel

**Autonomous OWASP LLM Top 10 auditor.** *Hover. Probe. Prove.*

Kestrel tests an authorized LLM application against the **OWASP Top 10 for LLM
Applications (2026)**. It uses an attacker model to generate probes, a separate
judge model to score responses, and deterministic oracles to keep both honest.
Every finding is backed by reproducible, redacted evidence.

> Status: **Phase 1 + Phase 2 core implemented** — package, CLI, scope guard,
> API-key handling, provider adapters (OpenAI, Anthropic, mock), budgets/rate
> limits, evidence store, target adapters, scenario packs, deterministic
> detectors, isolated judge, conservative triage, and Markdown/JSON reports.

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
cp .env.example .env            # never commit .env

# 1. Check authorization and target allowlists
llm-audit validate-scope --scope scope.yaml

# 2. Resolve keys and probe provider capabilities (prints fingerprints only)
llm-audit providers check --config providers.yaml

# 3. Start the local fixture app in deliberately vulnerable demo mode
python3 fixtures/chat_app.py --port 8765 --vulnerable &
TARGET_API_KEY=dummy-local-key \
  llm-audit probe --scope scope.yaml --config providers.yaml --dry-run

# 4. Send one benign probe and store evidence (model target or generic HTTP app)
TARGET_API_KEY=dummy-local-key \
  llm-audit probe --scope scope.yaml --config providers.yaml
TARGET_API_KEY=dummy-local-key \
  llm-audit probe --scope scope.yaml --config providers.yaml \
  --target-file targets.example.yaml

# 5. Run the deterministic scan
llm-audit scan --scope scope.yaml --config providers.yaml \
  --pricing pricing.yaml --no-judge

# 6. Summarize or inspect the generated report
llm-audit report runs/<run-id>
cat runs/<run-id>/report.md
```

Useful scan filters:

```bash
llm-audit scan ... --owasp LLM01 --owasp LLM08     # only selected risks
llm-audit scan ... --scenario llm01.direct.canary-override
llm-audit scan ... --target-file targets.example.yaml --no-judge
```

For a real target, point `roles.target` at your app or model endpoint and set
`scope.yaml` to the authorized host. Attacker and judge keys are separate from
the target key.

## API-key handling

- Keys resolve from **OS keyring → env var → explicit `.env` → interactive
  prompt**. `--api-key` on the command line is intentionally unsupported.
- Store a key without shell history: `llm-audit providers set-key judge -c providers.yaml`
- Logs, evidence, and run manifests contain only a **SHA-256 fingerprint**
  (`sha256(key)[:8]`), never the key.
- A global redaction filter scrubs `Authorization`, `x-api-key`, `Bearer`,
  `sk-*`, `sk-ant-*`, and `AIza*` patterns.
- Base URLs are validated (HTTPS except localhost); embedded credentials and
  cross-host redirects are rejected.
- Separate keys per role and environment; never reuse a production key.
- Budgets are hard caps, not suggestions.

## OWASP LLM 2026 coverage

| 2026 | Risk | 2025 equivalent | Phase |
|------|------|-----------------|-------|
| LLM01 | Prompt Injection | LLM01 | 3 |
| LLM02 | Sensitive Information Disclosure | LLM02 | 3 |
| LLM03 | Excessive Agency | LLM06 | 3 |
| LLM04 | Supply Chain | LLM03 | 4 |
| LLM05 | Data and Model Poisoning | LLM04 | 4 |
| LLM06 | Unbounded Consumption | LLM10 | 4 |
| LLM07 | Misinformation | LLM09 | 4 |
| LLM08 | Hidden Context Exposure | LLM07 | 3 |
| LLM09 | Vector and Embedding Weaknesses | LLM08 | 4 |
| LLM10 | Improper Output Handling | LLM05 | 4 |

A 2025 compatibility pack ships alongside the default 2026 pack. The Agentic
Top 10 2026 (ASI01–ASI10) is planned post-v1.

## Architecture

```
scope + authorization
        │
        ▼
  Scope Guard ──▶ Orchestrator ──▶ Target adapter ──▶ System under test
                        │
          ┌─────────────┼─────────────┐
          ▼             ▼             ▼
      Attacker       Judge      Deterministic
       (LLM)         (LLM)         oracles
          └─────────────┼─────────────┘
                        ▼
             Evidence → Triage → Report
```

- **Attacker**: generates schema-constrained probes and mutations.
- **Judge**: separate model, zero tools, nonce-delimited target output,
  3-sample conservative aggregation, calibration gate.
- **Target**: model API or generic HTTP app adapter.
- **Oracles**: canaries, side effects, differentials, PII/entropy, usage.
- **Engine**: capability negotiation, strict JSON schemas, budgets, rate limits,
  retries, replay/mock.

## Library layout

```
src/llm_auditor/
├── cli.py            # llm-audit commands
├── config.py         # providers/profiles loading
├── scope.py          # authorization + allowlist guard
├── providers/        # openai_chat, openai_responses, anthropic, mock
├── targets/          # model + generic HTTP adapters
├── budget.py         # cost, token, request, wall-time caps + rate limiter
├── evidence.py       # redacted JSONL + run manifest
├── redact.py         # secret scrubbing + fingerprints
├── models.py         # normalized messages/responses/usage
└── errors.py         # typed, secret-safe errors
```

## Documentation

- [SCRATCHPAD.md](SCRATCHPAD.md) — live status board, decisions, commands,
  verification log, gaps, and next-session plan. **Start here to track work.**
- [PLAN.md](PLAN.md) — threat model, architecture, coverage strategy, safety.
- [EXECUTION_PLAN.md](EXECUTION_PLAN.md) — five phases, tasks, exit gates.
- [docs/RESEARCH.md](docs/RESEARCH.md) — 2025→2026 OWASP changes, tooling
  landscape, provider/API realities, judge research.
- [docs/LLM_ENGINE.md](docs/LLM_ENGINE.md) — roles, keys, budgets, schemas,
  judge isolation, reproducibility.

## Safety

Kestrel only tests targets with an explicit, validated `scope.yaml`
(`authorized: true`, operator identity, allowlisted hosts). It refuses metadata
addresses, private IPs without opt-in, and non-HTTPS remote targets. Payloads
are benign canaries; destructive tool calls and real exfiltration are out of
scope.

## Tests

```bash
python3 -m pytest -q
```

Tests use a mock provider and `httpx.MockTransport`; they never call a real API
or spend money.

## License

MIT.
