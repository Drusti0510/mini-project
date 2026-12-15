"""Tests for externalized data/signatures.json and new problem types (Part 3)."""
import pytest

from rca import ranker
from rca.pipeline import run_investigation


def test_signatures_loaded_from_json_with_original_four():
    sigs = ranker.load_signatures()
    for key in (
        "db_connection_pool_exhaustion",
        "memory_exhaustion",
        "upstream_timeout",
        "config_error",
    ):
        assert key in sigs
    assert len(sigs) == 11


@pytest.mark.parametrize(
    ("error_msg", "expected_category"),
    [
        ("OSError: [Errno 28] No space left on device while writing /var/log/app.log", "disk_full"),
        ("getaddrinfo ENOTFOUND api.internal.svc: Temporary failure in name resolution", "dns_failure"),
        ("SSLHandshakeException: certificate has expired for gateway.example.com", "expired_certificate"),
        ("psycopg2.errors.DeadlockDetected: deadlock detected on table orders", "deadlock"),
        ("ConnectionRefusedError: ECONNREFUSED 10.0.1.5:443 502 Bad Gateway", "outside_service_down"),
        ("Pod payment-7d8f terminated with OOMKilled (exit code 137)", "container_oom_killed"),
        ("HTTP 429 Too Many Requests: rate limit exceeded, retry-after 30s", "rate_limiting"),
    ],
)
def test_new_problem_signatures_detected(error_msg, expected_category):
    logs = "\n".join(
        f"2026-10-09T12:00:{i:02d}Z ERROR svc: {error_msg}" for i in range(6)
    )
    out = run_investigation(logs)
    assert out["classification"] == "classified"
    assert out["hypotheses"][0]["category"] == expected_category
    assert out["unclassified_log_templates"] == []


def test_unknown_error_is_unclassified_with_no_confident_score():
    out = run_investigation("2026-10-09T12:00:00Z ERROR svc: mysterious cosmic bitflip")
    assert out["hypotheses"] == []
    assert out["classification"] == "unclassified"
    assert out["confidence"] is None
    assert len(out["unclassified_log_templates"]) == 1
    assert out["unclassified_log_templates"][0]["classification"] == "unclassified"
    assert out["unclassified_log_templates"][0]["confidence"] is None
