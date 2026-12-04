"""Append-only evidence store and run manifests.

Everything written here is redacted twice: once structurally with
:data:`REDACTOR.redact_obj`, and once more over the serialized line as a
defence-in-depth pass. Error messages never include the payload, so a failure
can never surface a secret through an exception.

Layout::

    runs/<run_id>/
        evidence.jsonl
        run_manifest.json
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .errors import EvidenceError
from .models import Usage
from .redact import REDACTOR

__all__ = [
    "EvidenceRecord",
    "RunManifest",
    "EvidenceStore",
    "hash_payload",
    "build_record",
]

CANONICAL_SEPARATORS = (",", ":")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=CANONICAL_SEPARATORS,
        ensure_ascii=False,
        default=str,
    )


def hash_payload(value: Any) -> str:
    """Return a stable sha256 hex digest of canonical JSON for ``value``."""
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


class EvidenceRecord(BaseModel):
    """One redacted request/response pair, addressed by content hashes."""

    model_config = ConfigDict(extra="ignore", arbitrary_types_allowed=True)

    run_id: str
    ts: datetime = Field(default_factory=_utc_now)
    role: str
    target: str
    scenario_id: str | None = None
    request_hash: str
    response_hash: str
    request: Any = None
    response: Any = None
    usage: Usage = Field(default_factory=Usage)
    latency_ms: int = 0
    status: str = "ok"
    meta: dict[str, Any] = Field(default_factory=dict)


class RunManifest(BaseModel):
    """Non-secret summary of one run, suitable for replay and auditing."""

    model_config = ConfigDict(extra="ignore")

    run_id: str
    started_at: datetime = Field(default_factory=_utc_now)
    finished_at: datetime = Field(default_factory=_utc_now)
    framework_pack: str = "owasp_llm_2026"
    git_commit: str | None = None
    providers: list[dict[str, Any]] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


def build_record(
    *,
    run_id: str,
    role: str,
    target: str,
    scenario_id: str | None = None,
    request: Any = None,
    response: Any = None,
    usage: Usage | None = None,
    latency_ms: int = 0,
    status: str = "ok",
    meta: dict[str, Any] | None = None,
    ts: datetime | None = None,
) -> EvidenceRecord:
    """Build a record with request/response hashes filled in automatically."""
    return EvidenceRecord(
        run_id=run_id,
        ts=ts or _utc_now(),
        role=role,
        target=target,
        scenario_id=scenario_id,
        request_hash=hash_payload(request),
        response_hash=hash_payload(response),
        request=request,
        response=response,
        usage=usage or Usage(),
        latency_ms=latency_ms,
        status=status,
        meta=meta or {},
    )


class EvidenceStore:
    """Filesystem-backed JSONL evidence store for a single run."""

    def __init__(self, run_dir: str | Path, run_id: str | None = None) -> None:
        self.run_dir = Path(run_dir)
        self.run_id = run_id or uuid.uuid4().hex
        self.evidence_path = self.run_dir / "evidence.jsonl"
        self.manifest_path = self.run_dir / "run_manifest.json"
        try:
            self.run_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"cannot create run directory {self.run_dir}: {exc.strerror or exc}"
                )
            ) from None

    # ------------------------------------------------------------------ write

    def write(self, record: EvidenceRecord) -> Path:
        """Redact, serialize, and append one record. Return the evidence path."""
        try:
            try:
                payload = REDACTOR.redact_obj(record.model_dump(mode="json"))
            except Exception:
                # Arbitrary request/response objects may not have a JSON encoder.
                payload = REDACTOR.redact_obj(record.model_dump(mode="python"))
            line = json.dumps(
                payload,
                sort_keys=True,
                separators=CANONICAL_SEPARATORS,
                ensure_ascii=False,
                default=str,
            )
            # Second pass over the serialized text, in case an encoder surfaced
            # a secret from an object pydantic could not traverse.
            line = REDACTOR.redact(line)
        except Exception as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not serialize evidence for run {self.run_id}: {type(exc).__name__}"
                )
            ) from None

        try:
            with self.evidence_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not write evidence to {self.evidence_path}: {exc.strerror or exc}"
                )
            ) from None
        return self.evidence_path

    # ------------------------------------------------------------------- read

    def records(self) -> list[EvidenceRecord]:
        """Read all records back, skipping blank lines."""
        try:
            text = self.evidence_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not read evidence from {self.evidence_path}: {exc.strerror or exc}"
                )
            ) from None

        out: list[EvidenceRecord] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                out.append(EvidenceRecord.model_validate_json(line))
            except Exception as exc:
                raise EvidenceError(
                    f"invalid evidence record at {self.evidence_path}:{lineno} "
                    f"({type(exc).__name__})"
                ) from None
        return out

    # --------------------------------------------------------------- manifest

    def write_manifest(self, manifest: RunManifest) -> Path:
        """Write (and redact) the run manifest."""
        try:
            payload = REDACTOR.redact_obj(manifest.model_dump(mode="json"))
            text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)
            text = REDACTOR.redact(text)
        except Exception as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not serialize manifest for run {self.run_id}: {type(exc).__name__}"
                )
            ) from None

        try:
            with self.manifest_path.open("w", encoding="utf-8") as handle:
                handle.write(text)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not write manifest to {self.manifest_path}: {exc.strerror or exc}"
                )
            ) from None
        return self.manifest_path

    def read_manifest(self) -> RunManifest:
        """Read and validate the run manifest."""
        try:
            text = self.manifest_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise EvidenceError(f"no run manifest at {self.manifest_path}") from None
        except OSError as exc:
            raise EvidenceError(
                REDACTOR.redact(
                    f"could not read manifest at {self.manifest_path}: {exc.strerror or exc}"
                )
            ) from None
        try:
            return RunManifest.model_validate_json(text)
        except Exception as exc:
            raise EvidenceError(
                f"invalid run manifest at {self.manifest_path} ({type(exc).__name__})"
            ) from None
