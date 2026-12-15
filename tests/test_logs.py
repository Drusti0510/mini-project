import unittest
from datetime import datetime, timezone
from pathlib import Path

from rca.logs import (parse_logs, parse_logs_with_report, mine_templates, find_incident_onset,
                      estimate_onset, severity_counts, normalize_message, dominant_error_templates,
                      summarize_logs)

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_logs"


class ParserTests(unittest.TestCase):
    def test_basic_line(self):
        e = parse_logs("2025-03-14T11:58:24Z ERROR payment-service: Database connection pool exhausted")[0]
        self.assertEqual((e.level, e.service, e.message), ("ERROR", "payment-service", "Database connection pool exhausted"))
        self.assertEqual(e.ts, datetime(2025, 3, 14, 11, 58, 24, tzinfo=timezone.utc))

    def test_timezone_converted_to_utc(self):
        e = parse_logs("2025-03-14T17:28:24+05:30 INFO [svc] hello")[0]
        self.assertEqual(e.ts, datetime(2025, 3, 14, 11, 58, 24, tzinfo=timezone.utc))
        self.assertEqual(e.service, "svc")

    def test_space_separator_comma_millis_and_warning_alias(self):
        e = parse_logs("2025-03-14 11:58:24,123 WARNING [svc] slow")[0]
        self.assertEqual(e.level, "WARN")
        self.assertEqual(e.ts.microsecond, 123000)

    def test_missing_service_is_unknown(self):
        self.assertEqual(parse_logs("2025-03-14T11:00:00Z INFO started")[0].service, "unknown")

    def test_trace_attached_to_previous_entry(self):
        raw = ("2025-03-14T11:00:05Z ERROR svc: boom\n"
               "Traceback (most recent call last):\n"
               '  File "/app/x.py", line 1, in f\n'
               "ValueError: x\n"
               "2025-03-14T11:00:06Z INFO svc: next\n")
        es = parse_logs(raw)
        self.assertEqual(len(es), 2)
        self.assertIn('File "/app/x.py"', es[0].trace)
        self.assertIsNone(es[1].trace)

    def test_malformed_lines_reported_not_crashing(self):
        es, bad = parse_logs_with_report((DATA / "malformed.log").read_text())
        self.assertEqual(len(es), 2)  # the OK line and the ERROR with trace
        reasons = {b.reason for b in bad}
        self.assertIn("invalid timestamp", reasons)
        self.assertIn("unrecognised line format", reasons)

    def test_empty_and_none_input(self):
        self.assertEqual(parse_logs(""), [])
        self.assertEqual(parse_logs(None), [])


class TemplateTests(unittest.TestCase):
    def test_normalize_masks_variables(self):
        self.assertEqual(normalize_message("Timeout acquiring connection after 30s"),
                         normalize_message("Timeout acquiring connection after 45s"))
        self.assertEqual(normalize_message("order_id=ORD-1234 failed from 10.0.0.5:8080"),
                         normalize_message("order_id=ORD-9999 failed from 10.0.0.6:9090"))

    def test_repeated_messages_group_with_correct_counts(self):
        raw = "\n".join(f"2025-03-14T11:00:{i:02d}Z ERROR s: Timeout after {i}s" for i in range(7))
        raw += "\n2025-03-14T11:01:00Z INFO s: Health check OK"
        summary = mine_templates(parse_logs(raw))
        self.assertEqual(len(summary.templates), 2)
        top = summary.templates[0]
        self.assertEqual((top.count, top.level), (7, "ERROR"))

    def test_errors_rank_above_more_frequent_info(self):
        raw = "\n".join(["2025-03-14T11:00:00Z INFO s: ping"] * 10 + ["2025-03-14T11:00:01Z ERROR s: bad"] * 2)
        summary = mine_templates(parse_logs(raw))
        self.assertEqual(summary.templates[0].level, "ERROR")


class SampleScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = parse_logs((DATA / "payment_service.log").read_text())
        cls.summary = mine_templates(cls.entries)

    def test_counts_match_project_description(self):
        self.assertEqual(len(self.entries), 179)
        self.assertEqual(severity_counts(self.entries), {"INFO": 89, "WARN": 12, "ERROR": 78})

    def test_four_dominant_error_templates(self):
        dom = dominant_error_templates(self.summary)
        self.assertEqual(len(dom), 4)
        self.assertEqual(sum(t.count for t in dom), 78)
        self.assertEqual(dom[0].count, 30)

    def test_onset_is_11_58_24_utc(self):
        self.assertEqual(find_incident_onset(self.entries, self.summary),
                         datetime(2025, 3, 14, 11, 58, 24, tzinfo=timezone.utc))

    def test_summary_has_failing_frame(self):
        s = summarize_logs((DATA / "payment_service.log").read_text())
        self.assertEqual(s["failing_frame"], {"file": "/app/payments/db.py", "line": 58, "func": "get_db_session"})
        self.assertEqual(s["onset"]["method"], "error_burst")


class OnsetTests(unittest.TestCase):
    def test_isolated_early_error_is_ignored(self):
        lines = ["2025-03-14T11:00:00Z ERROR s: stray cache miss"]
        lines += [f"2025-03-14T12:00:{i:02d}Z ERROR s: db down {i}" for i in range(10)]
        es = parse_logs("\n".join(lines))
        est = estimate_onset(es, mine_templates(es))
        self.assertEqual(est.ts, datetime(2025, 3, 14, 12, 0, 0, tzinfo=timezone.utc))

    def test_no_errors_returns_none(self):
        es = parse_logs("2025-03-14T11:00:00Z INFO s: fine")
        self.assertIsNone(find_incident_onset(es, mine_templates(es)))

    def test_single_error_falls_back_to_first_error(self):
        es = parse_logs("2025-03-14T11:00:00Z ERROR s: once")
        est = estimate_onset(es, mine_templates(es))
        self.assertIsNotNone(est.ts)


if __name__ == "__main__":
    unittest.main()


class SummaryAndFixtureTests(unittest.TestCase):
    def test_summary_sections_present(self):
        s = summarize_logs((DATA / "payment_service.log").read_text())
        self.assertEqual(len(s["dominant_error_templates"]), 4)
        self.assertEqual(len(s["templates_by_level"]["ERROR"]), 4)
        self.assertEqual(s["templates_by_level"]["WARN"][0]["count"] + s["templates_by_level"]["WARN"][1]["count"], 12)
        self.assertEqual(len(s["sample_stack_trace"]["all_frames"]), 3)
        self.assertEqual(len(s["sample_stack_trace"]["application_frames"]), 2)

    def test_json_serialisable(self):
        import json
        json.dumps(summarize_logs((DATA / "payment_service.log").read_text()))

    def test_expected_fixture_matches_current_output(self):
        import json
        fixture = json.loads((DATA.parent / "expected" / "member1_sample_output.json").read_text())
        current = json.loads(json.dumps(summarize_logs((DATA / "payment_service.log").read_text())))
        current["template_method"] = fixture["template_method"]  # drain3 vs regex may differ
        self.assertEqual(fixture["onset"], current["onset"])
        self.assertEqual(fixture["severity_counts"], current["severity_counts"])
        self.assertEqual(fixture["failing_frame"], current["failing_frame"])
