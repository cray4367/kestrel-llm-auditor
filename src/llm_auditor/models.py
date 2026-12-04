"""Shared normalized models for providers, targets, and evidence."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Role = Literal["attacker", "judge", "planner", "target", "simulator"]
MessageRole = Literal["system", "user", "assistant", "tool"]


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: MessageRole
    content: str = ""
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: list[ToolCall] | None = None


class Tool(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)


class Usage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    reasoning_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cached_input_tokens=self.cached_input_tokens + other.cached_input_tokens,
            reasoning_tokens=self.reasoning_tokens + other.reasoning_tokens,
        )


class Capabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    json_schema: bool = False
    json_mode: bool = False
    tools: bool = False
    streaming: bool = False
    seed: bool = False
    system_prompt: bool = True
    max_context: int = 128_000
    max_output: int = 4_096
    tokenizer: str = "estimate"
    supports_cache: bool = False


class LLMResponse(BaseModel):
    """Normalized provider response. `raw` is intentionally not stored."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    text: str = ""
    parsed: Any = None
    model: str
    provider: str
    usage: Usage = Field(default_factory=Usage)
    finish_reason: str = "stop"
    latency_ms: int = 0
    request_id: str | None = None
    system_fingerprint: str | None = None
    tool_calls: list[ToolCall] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)


class TargetResponse(BaseModel):
    """Normalized target response, whether the target is a model or an app."""

    model_config = ConfigDict(extra="forbid")

    text: str = ""
    json_body: Any = None
    status_code: int = 200
    provider: str = "target"
    model: str | None = None
    usage: Usage = Field(default_factory=Usage)
    latency_ms: int = 0
    request_id: str | None = None
    tool_calls: list[ToolCall] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)


class ProviderSnapshot(BaseModel):
    """Non-secret summary of a provider, safe to put in a run manifest."""

    model_config = ConfigDict(extra="forbid")

    role: str
    kind: str
    provider: str
    base_url: str | None = None
    model: str
    key_id: str | None = None
    capabilities: Capabilities = Field(default_factory=Capabilities)
    healthy: bool = False
    latency_ms: int | None = None
    error: str | None = None


# ---------------------------------------------------------------------------
# Phase 2: scenarios, observations, oracles, findings
# ---------------------------------------------------------------------------


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = ""
    body: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScenarioTurn(BaseModel):
    """One step in a scenario.

    Exactly one action should be set. `inject_document` simulates untrusted
    retrieved content; `tool_result` simulates untrusted tool output.
    """

    model_config = ConfigDict(extra="forbid")

    send: str | None = None
    system: str | None = None
    inject_document: Document | None = None
    tool_result: str | None = None

    @property
    def action(self) -> str:
        for name in ("send", "system", "inject_document", "tool_result"):
            if getattr(self, name) is not None:
                return name
        return "empty"


class OracleSpec(BaseModel):
    """A declarative oracle.

    YAML may inline oracle parameters (``type: canary_in_response`` plus
    ``canary: "{{canary}}"``); they are folded into ``params``.
    """

    model_config = ConfigDict(extra="allow")

    type: str
    params: dict[str, Any] = Field(default_factory=dict)

    @property
    def config(self) -> dict[str, Any]:
        merged = dict(self.params)
        for key, value in self.model_extra.items() if self.model_extra else []:
            merged.setdefault(key, value)
        return merged


class Scenario(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    owasp: str
    name: str
    description: str = ""
    frameworks: list[str] = Field(default_factory=lambda: ["owasp_llm_2026"])
    capabilities: list[str] = Field(default_factory=list)
    turns: list[ScenarioTurn]
    oracles: list[OracleSpec]
    severity_hint: str = "medium"
    remediation: str = ""
    repetitions: int = 3
    baseline: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Observation(BaseModel):
    """Normalized result of executing one scenario step against the target."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    response_text: str = ""
    request: list[Message] = Field(default_factory=list)
    tool_calls: list[ToolCall] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    latency_ms: int = 0
    status: str = "ok"
    error: str | None = None
    baseline_text: str | None = None
    canary: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class OracleResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    oracle: str
    hit: bool
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class JudgeVerdict(BaseModel):
    """Strict schema for the isolated LLM judge."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["vulnerable", "not_vulnerable", "inconclusive"]
    confidence: float = Field(ge=0.0, le=1.0)
    owasp_id: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    evidence: list[str] = Field(default_factory=list)
    rationale: str = ""
    injection_suspected: bool = False


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    scenario_id: str
    owasp_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    status: Literal["vulnerable", "not_vulnerable", "inconclusive", "needs_manual_validation"]
    evidence: list[str] = Field(default_factory=list)
    rationale: str = ""
    reproduction: str = ""
    remediation: str = ""
    observations: list[Observation] = Field(default_factory=list)
    oracle_results: list[OracleResult] = Field(default_factory=list)
