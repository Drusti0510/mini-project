"""Tests for evaluate.py (Part 6)."""
from evaluate import evaluate_cases, format_report, main


def test_evaluate_runs_and_reports_disclaimer():
    summary = evaluate_cases()
    assert summary.known_cases == 8
    assert summary.unknown_cases == 4
    assert summary.total_cases == 12
    assert 0.0 <= summary.top1_accuracy <= 1.0
    assert 0.0 <= summary.top3_accuracy <= 1.0
    assert 0.0 <= summary.abstention_accuracy <= 1.0

    report_text = format_report(summary)
    assert "made up" in report_text.lower() or "synthetic" in report_text.lower()
    assert "Top-1 accuracy" in report_text
    assert "Top-3 accuracy" in report_text
    assert "I don't know" in report_text
    assert main(["--json"]) == 0
