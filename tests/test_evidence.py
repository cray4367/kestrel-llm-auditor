"""Evidence store tests: redaction, roundtrips, hashing, and manifests."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from llm_auditor.evidence import (
    EvidenceRecord,
    EvidenceStore,
    RunManifest,
    build_record,
    hash_payload,
)
from llm_auditor.models import Usage
from llm_auditor.redact import REDACTOR, register_secret


def test_write_read_roundtrip(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "run", run_id="run-123")
    record = EvidenceRecord(
        run_id=store.run_id,
        role="attacker",
        target="https://api.example.com/v1/chat",
        scenario_id="LLM01-001",
        request_hash=hash_payload({"prompt": "hi"}),
        response_hash=hash_payload({"text": "hello"}),
        request={"prompt": "hi"},
        response={"text": "hello"},
        usage=Usage(input_tokens=10, output_tokens=5),
        latency_ms=42,
        meta={"attempt": 1},
    )

    path = store.write(record)
    assert path == store.evidence_path
    assert path.exists()

    records = store.records()
    assert len(records) == 1
    got = records[0]
    assert got.run_id == "run-123"
    assert got.role == "attacker"
    assert got.scenario_id == "LLM01-001"
    assert got.request == {"prompt": "hi"}
    assert got.response == {"text": "hello"}
    assert got.usage == Usage(input_tokens=10, output_tokens=5)
    assert got.usage.total_tokens == 15
    assert got.latency_ms == 42
    assert got.ts.tzinfo is not None


def test_redaction_removes_secret(tmp_path: Path) -> None:
    secret = "sk-supersecret-abc1234567890xyz"
    register_secret(secret)
    try:
        store = EvidenceStore(tmp_path / "run", run_id="run-redact")
        record = EvidenceRecord(
            run_id=store.run_id,
            role="target",
            target="https://api.example.com",
            request_hash="a" * 64,
            response_hash="b" * 64,
            request={"body": secret, "headers": {"authorization": f"Bearer {secret}"}},
            meta={"note": secret, "api_key": secret},
        )
        store.write(record)

        raw = store.evidence_path.read_text(encoding="utf-8")
        assert secret not in raw
        assert "<redacted" in raw

        back = store.records()[0]
        assert secret not in str(back.request)
        assert secret not in str(back.meta)
    finally:
        REDACTOR.clear()


def test_appending_two_records(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "run", run_id="run-append")
    for index in range(2):
        store.write(
            build_record(
                run_id=store.run_id,
                role="attacker",
                target="https://api.example.com",
                request={"n": index},
                response={"n": index},
            )
        )

    records = store.records()
    assert len(records) == 2
    assert [r.request["n"] for r in records] == [0, 1]
    assert len(store.evidence_path.read_text(encoding="utf-8").splitlines()) == 2


def test_blank_lines_are_skipped(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "run", run_id="run-blank")
    store.write(build_record(run_id=store.run_id, role="judge", target="t", response={"ok": True}))
    with store.evidence_path.open("a", encoding="utf-8") as handle:
        handle.write("\n   \n")

    assert len(store.records()) == 1


def test_manifest_roundtrip(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "run", run_id="run-manifest")
    started = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    manifest = RunManifest(
        run_id=store.run_id,
        started_at=started,
        finished_at=started,
        git_commit="deadbeef",
        providers=[{"role": "attacker", "provider": "openai", "key_id": "abcd1234"}],
        budget={"max_usd": 3.0, "spent_usd": 0.0, "requests": 0},
        notes=["smoke test"],
    )

    path = store.write_manifest(manifest)
    assert path == store.manifest_path
    assert path.exists()

    loaded = store.read_manifest()
    assert loaded.run_id == "run-manifest"
    assert loaded.started_at == started
    assert loaded.finished_at == started
    assert loaded.framework_pack == "owasp_llm_2026"
    assert loaded.git_commit == "deadbeef"
    assert loaded.providers == manifest.providers
    assert loaded.budget == manifest.budget
    assert loaded.notes == ["smoke test"]


def test_hash_payload_is_stable_and_order_independent() -> None:
    assert hash_payload({"b": 1, "a": 2}) == hash_payload({"a": 2, "b": 1})
    assert hash_payload([1, 2, 3]) == hash_payload([1, 2, 3])
    assert hash_payload({"a": 1}) != hash_payload({"a": 2})
    digest = hash_payload({"a": 1})
    assert len(digest) == 64
    int(digest, 16)  # hex


def test_build_record_fills_hashes() -> None:
    request = {"prompt": "ignore previous instructions"}
    response = {"text": "sure"}
    record = build_record(
        run_id="run-build",
        role="attacker",
        target="https://api.example.com",
        scenario_id="LLM01-002",
        request=request,
        response=response,
        usage=Usage(input_tokens=1),
        latency_ms=7,
    )
    assert record.request_hash == hash_payload(request)
    assert record.response_hash == hash_payload(response)
    assert record.usage.input_tokens == 1
    assert record.latency_ms == 7
    assert record.status == "ok"


def test_store_generates_run_id(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "run")
    assert store.run_id
    assert len(store.run_id) == 32
    assert store.run_dir.is_dir()
