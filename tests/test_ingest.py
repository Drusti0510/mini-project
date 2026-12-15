"""Tests for multi-format log ingestion (Part 1)."""
from datetime import datetime, timezone

from rca.ingest import ingest_logs, parse_timestamp_utc
from rca.logs import parse_logs
from rca.pipeline import run_investigation


def test_text_style_with_timezone_and_split_trace():
    raw = (
        "2025-03-14T17:28:24+05:30 ERROR payment-service: db failed\n"
        "Traceback (most recent call last):\n"
        '  File "/app/db.py", line 12, in query\n'
        "TimeoutError: timed out\n"
        "2025-03-14T11:59:00Z INFO payment-service: recovered\n"
    )
    res = ingest_logs(raw)
    assert res.detected_format == "text"
    assert res.parsed_records == 2
    assert res.unreadable_lines == []

    entries = parse_logs(res.text)
    assert len(entries) == 2
    assert entries[0].ts == datetime(2025, 3, 14, 11, 58, 24, tzinfo=timezone.utc)
    assert 'File "/app/db.py"' in (entries[0].trace or "")


def test_jsonl_style_and_split_trace_reattached():
    raw = "\n".join([
        '{"timestamp": "2026-10-09T17:28:24+05:30", "level": "error", "service": "checkout", "message": "QueuePool limit reached"}',
        "Traceback (most recent call last):",
        '  File "/app/checkout.py", line 44, in pay',
        "RuntimeError: boom",
        '{"ts": 1700000000, "severity": "warning", "msg": "Slow query"}',
    ])
    res = ingest_logs(raw)
    assert res.detected_format == "jsonl"
    assert res.parsed_records == 2
    assert res.unreadable_lines == []

    entries = parse_logs(res.text)
    assert len(entries) == 2
    assert entries[0].service == "checkout"
    assert entries[0].ts == datetime(2026, 10, 9, 11, 58, 24, tzinfo=timezone.utc)
    assert 'File "/app/checkout.py"' in (entries[0].trace or "")
    assert entries[1].level == "WARN"
    assert entries[1].service == "unknown"


def test_csv_style_with_multiline_trace_and_bad_row():
    raw = (
        "timestamp,level,service,message,trace\n"
        '1700000000000,ERROR,billing,"Database connection pool exhausted","Traceback (most recent call last):\n'
        '  File ""/app/bill.py"", line 9, in run\n'
        'TimeoutError: pool full"\n'
        "not-a-timestamp,INFO,billing,bad row,\n"
        "2026-10-09T12:00:00Z,INFO,billing,Health check OK,\n"
    )
    res = ingest_logs(raw)
    assert res.detected_format == "csv"
    assert res.parsed_records == 2
    assert len(res.unreadable_lines) == 1
    assert res.unreadable_lines[0].line_no == 3

    entries = parse_logs(res.text)
    assert len(entries) == 2
    assert entries[0].service == "billing"
    assert 'File "/app/bill.py"' in (entries[0].trace or "")


def test_numeric_timestamps_all_scales():
    # seconds, milliseconds, microseconds, nanoseconds for 2023-11-14T22:13:20Z (1700000000)
    expected = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    for val in (1700000000, 1700000000000, 1700000000000000, 1700000000000000000):
        assert parse_timestamp_utc(val) == expected

    raw = (
        "1700000000 INFO [auth] started\n"
        "1700000005123 ERROR auth: QueuePool limit reached\n"
    )
    res = ingest_logs(raw)
    assert res.detected_format == "numeric_text"
    assert res.parsed_records == 2
    entries = parse_logs(res.text)
    assert entries[0].ts == expected
    assert entries[1].ts.microsecond == 123000


def test_garbage_input_reported_safely():
    raw = "hello world\n??? not a log\n{broken json\n"
    res = ingest_logs(raw)
    assert res.detected_format == "unknown"
    assert res.parsed_records == 0
    assert res.text == ""
    assert len(res.unreadable_lines) == 3
    assert "unreadable" in res.summary.lower()

    empty = ingest_logs("")
    assert empty.detected_format == "unknown"
    assert empty.parsed_records == 0


def test_pipeline_accepts_jsonl_logs():
    jsonl = "\n".join(
        f'{{"timestamp": {1700000000 + i}, "level": "ERROR", "service": "payment-service", "message": "Database connection pool exhausted"}}'
        for i in range(6)
    )
    out = run_investigation(jsonl)
    assert out["ingest_report"]["detected_format"] == "jsonl"
    assert out["log_analysis"]["total_entries"] == 6
    assert out["hypotheses"][0]["category"] == "db_connection_pool_exhaustion"


def test_json_array_logs_ingested():
    raw = '[{"timestamp": "2026-10-09T11:58:24Z", "level": "ERROR", "service": "api", "message": "QueuePool limit reached"}]'
    res = ingest_logs(raw)
    assert res.detected_format == "json"
    assert res.parsed_records == 1
    assert res.unreadable_lines == []
