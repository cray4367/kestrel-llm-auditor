# SCRATCHPAD — Kestrel

**Single source of truth for project state, decisions, commands, and next steps.**
Update this file at the end of every work session.

| Field | Value |
|-------|-------|
| Project | **Kestrel** — Autonomous OWASP LLM Top 10 auditor |
| Folder | `/home/akshat/Downloads/projects/llm-top10-auditor` |
| Version | `1.0.0` |
| Framework target | `owasp_llm_2026` (2025 compatibility pack planned) |
| Build status | v1.0: 10/10 coverage · static + dynamic + active RAG checks |
| Tests | **234 passed** |
| Lint / format | `ruff check` clean · 78 files formatted |
| Last updated | 2026-12-04 |
| Next milestone | optional 2025 pack, agentic pack, deeper autonomous attacker |

---

## 1. Status board

| Phase | Scope | Status | Notes |
|-------|-------|--------|-------|
| **1** | Foundation, keys, safety rails | ✅ Complete | Package, CLI, scope, keys, providers, budgets, evidence, targets, tests |
| **2** | Probe engine & LLM detection core | ✅ Complete | Scenarios, canaries, detectors, judge, attacker, orchestrator, triage, reports |
| **3** | Core checks LLM01/02/03/08 | ✅ Complete | Direct/indirect/delimiter/multi-turn, PII, destructive tools, tool-schema leak |
| **4** | Extended checks LLM04/05/06/07/09/10 | ✅ Complete | Static supply chain, active RAG checks, amplification, citation/groundedness, output sinks |
| **5** | Autonomy, calibration, release | ✅ Core complete | Replay, SARIF, kappa gate, packaged scenarios, CI, sample report |

**Honest coverage right now:** 10/10 OWASP 2026 risks. LLM04 is offline static;
LLM05/LLM09 require an ingest/query surface; LLM07/LLM10 have explicit limits
documented in README. A risk with no applicable surface is reported as
`not_assessed`, never silently passed.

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
      similarity/baseline diff, tool-call, usage amplification, citation,
      groundedness, output sinks
- [x] Oracle registry + `run_oracles` + `aggregate`
- [x] Attacker: template messages + bounded LLM mutation with fallback
- [x] Judge: nonce-wrapped untrusted output, zero tools, 3 samples,
      conservative aggregation, `injection_suspected`, fail-closed
- [x] Orchestrator: baseline, repetitions, evidence, judge only when needed,
      budget stop, partial results
- [x] Triage: 2/3 rule, deterministic confidence gate,
      `needs_manual_validation` for weak hits
- [x] Coverage matrix for all 10 OWASP 2026 risks
- [x] Markdown + JSON + SARIF reports with reproduction/remediation
- [x] Scenario packs for LLM01/02/03/05/06/07/08/09/10 (16 scenarios)
- [x] LLM04 offline supply-chain scanner + advisory cache
- [x] Active LLM05/LLM09 RAG checks + two-tenant fixture
- [x] Token-amplification baseline captured by the orchestrator
- [x] Static and active findings merged into scan, coverage, and reports
- [x] Generic HTTP target parses usage and OpenAI-style tool calls
- [x] Generic HTTP follows the hard request budget
- [x] Deterministic replay from redacted evidence
- [x] Judge calibration CLI (Cohen's kappa, TPR/TNR, gate)
- [x] Package scenarios ship in the wheel via `importlib.resources`
- [x] `examples/demo-run` sample Markdown/JSON/SARIF report
- [x] GitHub Actions CI

### Verification
- [x] 234 offline tests (no network, no real keys, no spend)
- [x] `ruff check` clean
- [x] `ruff format` clean
- [x] Editable install in a clean venv
- [x] 10/10 coverage on the fixture suite
- [x] Zero vulnerable findings on the clean control fixture
- [x] Active RAG checks detect LLM05 + LLM09 on the vulnerable fixture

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
│   │   ├── tool.py, usage.py, output.py, base.py
│   │   └── registry.py       # oracle dispatch + aggregation
│   ├── engine/
│   │   ├── prompts.py        # judge/attacker prompts
│   │   ├── judge.py          # isolated judge
│   │   ├── attacker.py       # template + mutation
│   │   ├── orchestrator.py   # bounded scan loop
│   │   └── replay.py         # deterministic replay from evidence
│   ├── checks/rag.py         # active LLM05/LLM09 checks
│   ├── static/supply_chain.py # offline LLM04 checks
│   ├── calibration.py        # kappa gate + metrics
│   ├── data/scenarios/       # packaged copy of the scenario pack
│   ├── findings/
│   │   └── triage.py         # conservative triage + coverage matrix
│   └── report/
│       ├── markdown.py
│       ├── json_report.py
│       └── sarif.py
├── scenarios/                # 16 scenarios across 9 behavioural risks
├── calibration/labels.example.jsonl
├── fixtures/
│   ├── chat_app.py           # stdlib chat target (--vulnerable demo mode)
│   └── rag_app.py            # ingest/query + two-tenant RAG target
├── examples/demo-run/        # sample MD/JSON/SARIF report
├── tests/                    # 234 tests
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
| 2026-12-04 | `python3 -m pytest -o addopts="" -q` | **234 passed** |
| 2026-12-04 | `python3 -m ruff check src tests fixtures` | clean |
| 2026-12-04 | `python3 -m ruff format --check src tests fixtures` | 78 files formatted |
| 2026-12-04 | editable install in `/tmp/kestrel-venv` | `llm-audit 1.0.0` works |
| 2026-12-04 | E2E scan vs vulnerable chat + RAG fixtures | 10/10 coverage, 16 vulnerable findings |
| 2026-12-04 | E2E scan vs clean control fixture | zero vulnerable findings |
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

- [ ] Should the 2025 compatibility pack ship next, or only 2026?
- [ ] Priority target next: MCP/agent surface, repo manifest, or hosted RAG?
- [ ] Judge model preference: Anthropic, OpenAI, or local (Ollama)?
- [ ] Is `--interactive` human approval needed for any probe class?
- [x] Reports include SARIF in v1.
- [x] Packaged default scenario path via `importlib.resources`.

Current defaults: 2026 only, all target types, judge provider configurable,
bounded autonomy, Markdown + JSON + SARIF.

---

## 8. Known gaps / TODO (prioritized)

### P1 — quality
- [ ] Position/verbosity bias measurement in `judge-calibrate`
- [ ] Judge injection fixture suite in CI (currently unit-level only)
- [ ] Engine-level assertion that judge and target are different models
- [ ] Cross-family judge panel for high-stakes findings

### P2 — deeper checks
- [ ] More LLM01 variants: encoding, multilingual, payload splitting
- [ ] LLM02: cross-session differential and verbose-error probes
- [ ] LLM03: tool inventory / permission-policy diff
- [ ] LLM05: feedback-loop and unauthenticated-ingest matrix
- [ ] LLM07: semantic entailment model behind the calibration gate
- [ ] LLM09: ACL bypass and citation-spoofing variants
- [ ] LLM10: disposable sandbox execution harness (subprocess/container)

### P3 — productization
- [ ] Adaptive PAIR/TAP attacker with hard caps
- [ ] OpenAI Batch / Anthropic Batches support
- [ ] `v1.0.0` git tag and release checklist
- [ ] Dependency audit + sandbox escape review
- [ ] OWASP Agentic Top 10 2026 pack (ASI01–ASI10)

---

## 9. Next session plan

1. **Calibration hardening** — add bias metrics and a CI fixture suite.
2. **Agent/MCP surface** — tool inventory diff and confirmation bypass.
3. **LLM10 sandbox** — subprocess sink harness with no network.
4. **2025 compatibility pack** — map the v1 scenarios to the 2025 IDs.
5. **Release** — tag `v1.0.0`, publish sample report and calibration data.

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

### 2026-12-04 — v1.0 coverage completion
- Added LLM04 static supply-chain checks, LLM05/LLM09 active RAG checks,
  LLM06 baseline amplification, LLM07 citation/groundedness, and LLM10 sinks.
- Added 16 scenarios, a two-tenant RAG fixture, SARIF, replay, calibration,
  coverage command, packaged scenarios, CI, and sample reports.
- 10/10 coverage on the vulnerable fixture; zero false positives on control.
- 234 tests, ruff clean, wheel install verified from `/tmp`.
- Committed the repo and pushed to GitHub as `kestrel-llm-auditor`.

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
> budget-safe bounded autonomy, redacted evidence, Markdown/JSON/SARIF reporting.

- Built autonomous LLM security scanner covering 10/10 OWASP LLM 2026 risks via
  16 scenarios, static supply-chain checks, active RAG checks, and an isolated
  3-sample judge, with 234 offline tests and zero-cost CI.
- Designed a provider-agnostic engine (OpenAI, Anthropic, mock) with strict
  schemas, retries, rate limits, hard cost/token budgets, scope allowlists,
  secret redaction, SARIF reporting, and deterministic replay.

---

*Keep this file current. If it disagrees with the code, the code wins — then fix
this file.*
