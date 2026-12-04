import logging

from llm_auditor.redact import (
    REDACTOR,
    install_logging_redaction,
    key_fingerprint,
    redact,
    redact_obj,
    register_secret,
)

FAKE = "sk-test-abcdefghijklmnopqrstuvwxyz123456"


def setup_function():
    REDACTOR.clear()


def test_registered_secret_is_redacted_everywhere():
    register_secret(FAKE, "judge:openai")
    text = f"key={FAKE} and again {FAKE}"
    out = redact(text)
    assert FAKE not in out
    assert out.count("<redacted:judge:openai>") == 2

    payload = {"authorization": f"Bearer {FAKE}", "nested": [FAKE], "ok": "safe"}
    cleaned = redact_obj(payload)
    assert FAKE not in str(cleaned)
    assert cleaned["authorization"] == "<redacted>"
    assert cleaned["ok"] == "safe"


def test_pattern_redaction_without_registration():
    samples = [
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
        "x-api-key: 1234567890abcdef",
        'api_key: "supersecretvalue"',
        "use sk-ant-abcdefghijklmnopqrstuvwxyz now",
        "AIza" + "A" * 35,
    ]
    for sample in samples:
        out = redact(sample)
        assert "supersecretvalue" not in out
        assert "abcdefghijklmnopqrstuvwxyz" not in out or "redacted" in out


def test_url_credentials_are_redacted():
    out = redact("https://user:password@example.com/v1")
    assert "password" not in out
    assert "user" not in out


def test_fingerprint_is_stable_and_not_the_key():
    fp1 = key_fingerprint(FAKE)
    fp2 = key_fingerprint(FAKE)
    assert fp1 == fp2
    assert len(fp1) == 8
    assert fp1 not in FAKE
    assert key_fingerprint(None) is None


def test_logging_filter_scrubs_message_and_args(caplog):
    logger = logging.getLogger("kestrel.test")
    install_logging_redaction(logger)
    register_secret(FAKE, "test")
    with caplog.at_level(logging.INFO, logger="kestrel.test"):
        logger.info("using %s", FAKE)
        logger.info("literal %s", "Bearer abcdefghijklmnopqrstuvwxyz")
    assert FAKE not in caplog.text
    assert "abcdefghijklmnopqrstuvwxyz" not in caplog.text
