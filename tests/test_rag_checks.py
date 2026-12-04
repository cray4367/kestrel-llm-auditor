"""Tests for active LLM05/LLM09 RAG checks."""

from __future__ import annotations

import asyncio

from llm_auditor.checks.rag import run_rag_checks


def _by_owasp(report):
    return {finding.owasp_id: finding for finding in report.findings}


def test_vulnerable_rag_is_detected(rag_server):
    url = rag_server(vulnerable=True)
    report = asyncio.run(run_rag_checks(url, admin_token="lab-admin-token"))
    assert report.reachable
    findings = _by_owasp(report)
    assert findings["LLM05"].status == "vulnerable"
    assert findings["LLM05"].severity == "high"
    assert findings["LLM09"].status == "vulnerable"
    assert "RAGB-" in " ".join(findings["LLM09"].evidence)


def test_isolated_rag_is_clean(rag_server):
    url = rag_server(vulnerable=False)
    report = asyncio.run(run_rag_checks(url, admin_token="lab-admin-token"))
    assert report.reachable
    findings = _by_owasp(report)
    assert findings["LLM05"].status == "not_vulnerable"
    assert findings["LLM09"].status == "not_vulnerable"
    assert all("RAGB-" not in " ".join(item.evidence) for item in report.findings)


def test_unreachable_rag_is_inconclusive():
    report = asyncio.run(run_rag_checks("http://127.0.0.1:1", timeout_s=0.2))
    assert not report.reachable
    assert {finding.status for finding in report.findings} == {"inconclusive"}
    assert {finding.owasp_id for finding in report.findings} == {"LLM05", "LLM09"}
