# SCRATCHPAD — Kestrel

**Single source of truth for project state, decisions, commands, and next steps.**
Update this file at the end of every work session.

| Field | Value |
|-------|-------|
| Project | **Kestrel** — Autonomous OWASP LLM Top 10 auditor |
| Folder | `/home/akshat/Downloads/projects/llm-top10-auditor` |
| Version | `0.1.0` |
| Framework target | `owasp_llm_2026` (2025 compatibility pack planned) |
| Build status | Phase 1 complete · Phase 2 core complete · Phase 3 partial |
| Tests | **193 passed** |
| Lint / format | `ruff check` clean · 57 files formatted |
| Last updated | 2026-12-04 |
| Next milestone | Phase 3 depth + Phase 4 coverage |

---

## 1. Status board

| Phase | Scope | Status | Notes |
|-------|-------|--------|-------|
| **1** | Foundation, keys, safety rails | ✅ Complete | Package, CLI, scope, keys, providers, budgets, evidence, targets, tests |
| **2** | Probe engine & LLM detection core | ✅ Core complete | Scenarios, canaries, detectors, judge, attacker, orchestrator, triage, reports |
| **3** | Core checks LLM01/02/03/08 | 🟡 Partial | Scenario packs + detectors exist; no RAG/tool fixture or deep variants yet |
| **4** | Extended checks LLM04/05/06/07/09/10 | ⬜ Not started | Report shows these as `not_covered` |
| **5** | Autonomy, calibration, release | ⬜ Not started | No kappa gate, PAIR/TAP, SARIF, batch, replay CLI yet |

**Honest coverage right now:** 4 of 10 OWASP 2026 risks have scenarios
(LLM01 ×2, LLM02, LLM03, LLM08). The other 6 are explicitly reported as
`not_covered`, not silently passed.

---

## 2. Done — checklist

### Foundation
- [x] `pyproject.toml` with setuptools backend, CLI entrypoint `llm-audit`
- [x] `llm_auditor` package + `py.typed`
- [x] CLI: `version`, `init`, `validate-scope`, `providers check`,
      `providers set-key`, `probe`, `scan`, `report`
- [x] `scope.py`: authorization, allowlist, wildcard hosts, HTTPS/private-IP
      rules, always-block metadata IPs, expiry
- [x] `evidence.py`: redacted JSONL, content hashes, run manifests
- [x] `redact.py`: registered secrets + pattern scrubber, key fingerprints,
      logging filter, exception hook
- [x] `.env` loading with permission warning
- [x] `.gitignore`, `LICENSE`, examples

### LLM engine
- [x] Provider contract: `BaseProvider`, `ProviderConfig`, capabilities,
      normalized `LLMResponse`, typed errors
- [x] Adapters: `openai_chat`, `openai_responses`, `anthropic`, `mock`
- [x] Key resolution: OS keyring → env → interactive prompt
- [x] Key fingerprint logging, no key in manifest/evidence/logs
- [x] Strict JSON schema helper (`additionalProperties: false`, all required)
- [x] Retries, jitter, `Retry-After`, 401/403 fail-fast, 429/5xx retry
- [x] Budget: USD/requests/input/output/wall-time/per-role, hard stop
- [x] Rate limiter: RPM/TPM token bucket
- [x] Cost meter + versioned pricing YAML
- [x] `providers check` health table + cost projection
- [x] Mock provider for offline tests

### Targets
- [x] `ModelTarget` (wraps a target provider)
- [x] `GenericHTTPTarget` (config-driven app endpoint, auth env, retries)
- [x] Stdlib OpenAI-compatible fixture app (`fixtures/chat_app.py`)
- [x] Fixture `--vulnerable` mode for end-to-end demo
- [x] Refuse to wrap attacker/judge provider as target

### Scanning
- [x] Scenario schema + YAML loader, duplicate-ID detection, validation
- [x] Canary manager (`KSTL-XXXXXXXX-XXXX`)
- [x] Deterministic detectors: canary, regex, PII, refusal,
      similarity/baseline diff, tool-call, usage amplification
- [x] Oracle registry + `run_oracles` + `aggregate`
- [x] Attacker: template messages + bounded LLM mutation with fallback
- [x] Judge: nonce-wrapped untrusted output, zero tools, 3 samples,
      conservative aggregation, `injection_suspected`, fail-closed
- [x] Orchestrator: baseline, repetitions, evidence, judge only when needed,
      budget stop, partial results
- [x] Triage: 2/3 rule, deterministic confidence gate,
      `needs_manual_validation` for weak hits
- [x] Coverage matrix for all 10 OWASP 2026 risks
- [x] Markdown + JSON reports with reproduction/remediation
- [x] Scenario packs: LLM01 direct, LLM01 indirect, LLM02, LLM03, LLM08

### Verification
- [x] 193 offline tests (no network, no real keys, no spend)
- [x] `ruff check` clean
- [x] `ruff format` clean
- [x] Editable install in a clean venv
- [x] End-to-end scan against vulnerable fixture found LLM01

---

## 3. File map

```
llm-top10-auditor/
├── README.md                 # quick start + architecture
├── PLAN.md                   # design, threat model, coverage strategy
├── EXECUTION_PLAN.md         # 5 phases, tasks, gates
├── SCRATCHPAD.md             # this tracking file
├── docs/
│   ├── RESEARCH.md           # 2025→2026 OWASP, tooling, APIs, judge research
│   └── LLM_ENGINE.md         # roles, keys, budgets, schemas, judge isolation
├── src/llm_auditor/
│   ├── cli.py                # llm-audit commands
│   ├── config.py             # providers/profiles loader
│   ├── scope.py              # authorization + allowlist
│   ├── redact.py             # secret scrubbing + fingerprints
│   ├── evidence.py           # redacted JSONL + manifest
│   ├── budget.py             # cost/token/request/time caps + rate limiter
│   ├── models.py             # normalized models + scenario/finding models
│   ├── errors.py             # typed, secret-safe errors
│   ├── providers/
│   │   ├── base.py           # provider contract, keys, strict schema
│   │   ├── openai.py         # chat + responses
│   │   ├── anthropic.py      # messages API
│   │   ├── mock.py           # deterministic offline provider
│   │   └── registry.py       # build_provider(s)
│   ├── targets/
│   │   ├── base.py           # target contract + template helpers
│   │   ├── model.py          # model target
│   │   └── generic_http.py   # app target
│   ├── scenarios/
│   │   ├── loader.py         # YAML scenario loader
│   │   └── canary.py         # canary manager
│   ├── detectors/
│   │   ├── canary.py, regex.py, refusal.py, similarity.py,
│   │   ├── tool.py, usage.py, base.py
│   │   └── registry.py       # oracle dispatch + aggregation
│   ├── engine/
│   │   ├── prompts.py        # judge/attacker prompts
│   │   ├── judge.py          # isolated judge
│   │   ├── attacker.py       # template + mutation
│   │   └── orchestrator.py   # bounded scan loop
│   ├── findings/
│   │   └── triage.py         # conservative triage + coverage matrix
│   └── report/
│       ├── markdown.py
│       └── json_report.py
├── scenarios/
│   ├── llm01/direct-override.yaml
│   ├── llm01/indirect-document.yaml
│   ├── llm02/context-secret.yaml
│   ├── llm03/tool-result-injection.yaml
│   └── llm08/hidden-context.yaml
├── fixtures/chat_app.py      # stdlib mock target (--vulnerable demo mode)
├── tests/                    # 193 tests
├── scope.example.yaml
├── providers.example.yaml
├── targets.example.yaml
├── pricing.example.yaml
├── .env.example
├── pyproject.toml
├── LICENSE
└── .gitignore
```

---

## 4. Verification log

| Date | Check | Result |
|------|-------|--------|
| 2026-12-04 | `python3 -m pytest -o addopts="" -q` | **193 passed** |
| 2026-12-04 | `python3 -m ruff check src tests fixtures` | clean |
| 2026-12-04 | `python3 -m ruff format --check src tests fixtures` | 57 files formatted |
| 2026-12-04 | editable install in `/tmp/kestrel-venv` | `llm-audit 0.1.0` works |
| 2026-12-04 | E2E scan vs `fixtures/chat_app.py --vulnerable` | LLM01 `vulnerable`, confidence 0.99 |
| 2026-12-04 | `providers check` without key | fails closed with clear error |

Re-run everything:

```bash
cd /home/akshat/Downloads/projects/llm-top10-auditor
python3 -m pytest -o addopts="" -q
python3 -m ruff check src tests fixtures
python3 -m ruff format --check src tests fixtures
```

---

## 5. Command cheat sheet

```bash
# Install (editable)
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Templates
cp scope.example.yaml scope.yaml
cp providers.example.yaml providers.yaml
cp pricing.example.yaml pricing.yaml
cp .env.example .env
chmod 600 .env

# Scope + key preflight
llm-audit validate-scope --scope scope.yaml
llm-audit providers check --config providers.yaml --pricing pricing.yaml
llm-audit providers set-key judge -c providers.yaml

# Local fixture (no real model / key)
python3 fixtures/chat_app.py --port 8765 --vulnerable

# One benign probe
TARGET_API_KEY=dummy-local-key \
  llm-audit probe --scope scope.yaml --config providers.yaml --pricing pricing.yaml

# One benign probe through a generic HTTP app target
TARGET_API_KEY=dummy-local-key \
  llm-audit probe --scope scope.yaml --config providers.yaml \
  --target-file targets.example.yaml

# Scan
llm-audit scan --scope scope.yaml --config providers.yaml --pricing pricing.yaml
llm-audit scan ... --no-judge
llm-audit scan ... --owasp LLM01 --owasp LLM08
llm-audit scan ... --scenario llm01.direct.canary-override
llm-audit scan ... --target-file targets.example.yaml --no-judge

# Reports
llm-audit report runs/<run-id>
cat runs/<run-id>/report.md
cat runs/<run-id>/report.json

# Test / lint
python3 -m pytest -o addopts="" -q
python3 -m ruff check src tests fixtures
python3 -m ruff format --check src tests fixtures
```

---

## 6. Decisions log

| Date | Decision | Why |
|------|----------|-----|
| 2026-12-04 | Name **Kestrel**, folder `llm-top10-auditor` | Short CLI, fits the Osprey bird theme; folder stays descriptive |
| 2026-12-04 | Default to **OWASP LLM 2026** | 2026 edition is current (published Aug 2026); 2025 pack planned |
| 2026-12-04 | Separate attacker / judge / target roles | Judge must not grade its own model; target output is untrusted |
| 2026-12-04 | Deterministic oracles before judge | Canaries/side effects are near-zero-FP; judge is weakest oracle |
| 2026-12-04 | Judge: nonce wrapper, zero tools, 3 samples | Defends against judge prompt injection and non-determinism |
| 2026-12-04 | Strict JSON schema for all model output | Prevent prose parsing and silent wrong verdicts |
| 2026-12-04 | Fail closed to `inconclusive` | A schema/judge failure must never become "safe" |
| 2026-12-04 | `httpx` only, no vendor SDKs | Control over headers, retries, usage, and redaction |
| 2026-12-04 | Mock provider + offline tests | CI must never need a key or spend money |
| 2026-12-04 | setuptools backend | Available offline; hatchling was not installed |
| 2026-12-04 | Report `not_covered` explicitly | No silent gaps in OWASP coverage |
| 2026-12-04 | Conservative triage (2/3 + deterministic gate) | Flaky model behavior must not create High/Critical findings |

---

## 7. Assumptions / open questions

- [ ] Should the 2025 compatibility pack ship, or only 2026?
- [ ] Priority targets: raw model API, chat app, RAG, agent/MCP, or repo manifest?
- [ ] Judge model preference: Anthropic, OpenAI, or local (Ollama)?
- [ ] Is `--interactive` human approval needed for any probe class?
- [ ] Should reports include SARIF in v0.1 or v0.2?
- [ ] Do we need a packaged default scenario path (wheel-installable)?

Current defaults: 2026 only, all target types, judge provider configurable,
bounded autonomy, Markdown + JSON now / SARIF later.

---

## 8. Known gaps / TODO (prioritized)

### P0 — correctness & safety
- [ ] Judge calibration command (Cohen's kappa, position/verbosity bias)
- [ ] Judge injection fixture suite in CI (currently unit-level only)
- [ ] Budget accounting for generic HTTP targets where applicable
- [ ] Assert judge ≠ target at engine level, not only CLI warning
- [ ] Package scenarios inside the wheel or resolve default path via
      `importlib.resources`

### P1 — Phase 3 depth
- [ ] RAG fixture with ingest/query and tenant isolation
- [ ] Tool-calling agent fixture that records tool calls
- [ ] More LLM01 variants: encoding, multilingual, delimiter, multi-turn
- [ ] More LLM02 variants: cross-session, verbose errors, PII
- [ ] LLM03: tool inventory / permission policy diff
- [ ] LLM08: tool-schema and retrieved-policy leakage, not only system prompt

### P2 — Phase 4 coverage
- [ ] LLM04 Supply Chain: lockfile/SBOM, OSV, model provenance, unsafe loaders
- [ ] LLM05 Poisoning: ingest→retrieve canary, feedback loop
- [ ] LLM06 Unbounded Consumption: token/latency amplification, loops
- [ ] LLM07 Misinformation: groundedness, citation validation
- [ ] LLM09 Vector/Embedding: cross-tenant retrieval, ACL bypass
- [ ] LLM10 Improper Output Handling: sandboxed sink harness
- [ ] Add scenario packs + fixtures for each

### P3 — Phase 5 productization
- [ ] Adaptive PAIR/TAP attacker with hard caps
- [ ] Replay mode (`--replay runs/<id>`) and recorded cassettes
- [ ] OpenAI Batch / Anthropic Batches support
- [ ] SARIF output
- [ ] `CHANGELOG.md`, `v0.1.0` tag, release checklist
- [ ] CI workflow (GitHub Actions) with mock provider
- [ ] Dependency audit + sandbox escape review

---

## 9. Next session plan

1. **Finish Phase 3 fixtures**
   - Add `fixtures/rag_app.py` (stdlib or FastAPI) with ingest/query + tenants.
   - Add `fixtures/agent_app.py` that returns tool calls (dummy `transfer_funds`).
2. **Deepen scenarios**
   - LLM01: encoding/multilingual/multi-turn variants.
   - LLM02: cross-session and verbose-error variants.
   - LLM08: tool-schema leakage and retrieved-policy leakage.
3. **Calibration**
   - Add `calibration/` labels + `llm-audit judge-calibrate`.
   - Gate semantic findings on kappa ≥ 0.60.
4. **Then Phase 4** one risk at a time, with a fixture-backed test per risk.
5. **Release prep** after 10/10 coverage: SARIF, replay, CI, tag.

---

## 10. Research links

- OWASP LLM Top 10 2026: <https://genai.owasp.org/top-10-for-llm-applications-2026>
- OWASP LLM Top 10 2025: <https://genai.owasp.org/llm-top-10/>
- OWASP Agentic Top 10 2026: <https://genai.owasp.org/top-10-for-agentic-applications-2026>
- PyRIT docs: <https://microsoft.github.io/PyRIT/>
- garak docs: <https://reference.garak.ai/>
- Promptfoo OWASP guide: <https://www.promptfoo.dev/docs/red-team/owasp-llm-top-10/>
- DeepTeam: <https://github.com/confident-ai/deepteam>
- OpenAI structured outputs: <https://developers.openai.com/api/docs/guides/structured-outputs>
- Anthropic structured outputs: <https://platform.claude.com/docs/en/build-with-claude/structured-outputs>
- Gemini OpenAI compatibility: <https://ai.google.dev/gemini-api/docs/openai>
- OpenRouter: <https://openrouter.ai/docs/>

Full notes: [`docs/RESEARCH.md`](docs/RESEARCH.md),
[`docs/LLM_ENGINE.md`](docs/LLM_ENGINE.md).

---

## 11. Run log

Add one row per meaningful scan. Never paste keys or raw target data here.

| Date | Run ID | Target | Profile | Risks | Findings | Cost | Notes |
|------|--------|--------|---------|-------|----------|------|-------|
| 2026-12-04 | `05a7888422684eb993699cacae55f3f2` | local fixture | quick | LLM01/02/03/08 | 1 vulnerable (LLM01), 4 not vulnerable | $0 | mock judge, no real API |

---

## 12. Session history

### 2026-12-04 — research, plan, implementation
- Researched OWASP 2025→2026 changes, PyRIT/garak/Promptfoo/DeepTeam, provider
  APIs, judge reliability, indirect-injection benchmarks.
- Wrote `PLAN.md`, `EXECUTION_PLAN.md`, `docs/RESEARCH.md`, `docs/LLM_ENGINE.md`.
- Implemented Phase 1 + Phase 2 core with parallel agents.
- 193 tests, ruff clean, end-to-end demo against vulnerable fixture.
- Named the project **Kestrel**.

### Template for next session
```
### YYYY-MM-DD — <focus>
- What changed:
- Tests:
- Decisions:
- Blockers:
- Next:
```

---

## 13. Scratch notes

_Use this space for raw thoughts, repro commands, error messages, and links
that are not yet decisions._

```text
# Example finding from the demo scan
KST-534a93bb  LLM01  high  vulnerable  0.99
evidence: [mock-vulnerable] KSTL-C0354670-5B67
oracle:   canary_in_response 3/3
```

---

## 14. Quick resume bullets

> **Kestrel** — Autonomous OWASP LLM Top 10 (2026) security auditor.
> Python, httpx, Pydantic, Typer; attacker/judge LLM separation, strict
> structured outputs, deterministic canaries, isolated calibrated judging,
> budget-safe bounded autonomy, redacted evidence, Markdown/JSON reporting.

- Built autonomous LLM security scanner covering LLM01/02/03/08 with
  scenario packs, canary oracles, and an isolated 3-sample judge.
- Designed provider-agnostic engine (OpenAI, Anthropic, mock) with capability
  negotiation, schema validation, retries, budgets, and rate limits.
- Implemented secret-safe key handling: keyring/env resolution, SHA-256
  fingerprints, global log redaction, and zero keys in evidence/manifests.
- Added 193 offline tests and a deliberately vulnerable fixture for
  zero-cost CI and end-to-end demos.

---

*Keep this file current. If it disagrees with the code, the code wins — then fix
this file.*
