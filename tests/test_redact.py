"""Tests for PII/secret redaction before AI calls (Part 5)."""
import io
import json
from unittest import mock

from rca import llm
from rca.redact import redact_text


def test_redacts_all_sensitive_types_and_counts():
    raw = (
        "User alice.smith@example.com failed auth from 10.24.8.15; "
        "password=SuperSecret99! Authorization: Bearer abcdef1234567890xyz "
        "api_key=sk_live_1234567890abcdef "
        "card=4111-1111-1111-1111"
    )
    res = redact_text(raw)
    assert "alice.smith@example.com" not in res.text
    assert "10.24.8.15" not in res.text
    assert "SuperSecret99!" not in res.text
    assert "abcdef1234567890xyz" not in res.text
    assert "sk_live_1234567890abcdef" not in res.text
    assert "4111-1111-1111-1111" not in res.text

    assert res.counts["emails"] == 1
    assert res.counts["ips"] == 1
    assert res.counts["passwords"] == 1
    assert res.counts["tokens"] == 2
    assert res.counts["cards"] == 1
    assert res.total == 6


def test_order_number_is_not_mistaken_for_card_number():
    raw = (
        "Payment failed order_id=ORD-4111111111111111 "
        "order_number=4111111111111111 "
        "order_id=1234567890123456"
    )
    res = redact_text(raw)
    assert "4111111111111111" in res.text
    assert "1234567890123456" in res.text
    assert res.counts["cards"] == 0
    assert res.total == 0


def test_ai_prompt_is_redacted_before_sending():
    sent_payloads = []

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"response": "POSSIBLE ROOT CAUSE: DB\nREASONING: [E1] heuristic\nSUPPORTING EVIDENCE:\n- [E1]"}).encode("utf-8")

    def fake_urlopen(req, timeout=120):
        sent_payloads.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    hyp = {"title": "DB pool leak", "confidence": 0.8, "evidence": ["E1"]}
    ev = [{"id": "E1", "summary": "User bob@acme.com from 192.168.1.50 failed with token=mysecrettoken99"}]

    with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
        out = llm.explain_investigation(hyp, ev)

    assert len(sent_payloads) == 1
    prompt_sent = sent_payloads[0]["prompt"]
    assert "bob@acme.com" not in prompt_sent
    assert "192.168.1.50" not in prompt_sent
    assert "mysecrettoken99" not in prompt_sent
    assert out["redacted"]["total"] == 3
