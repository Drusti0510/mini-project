import json
import unittest
from pathlib import Path
from unittest import mock

from rca.pipeline import run_investigation

DATA = Path(__file__).resolve().parent.parent / "data"
LOG = (DATA / "sample_logs" / "payment_service.log").read_text()


class PipelineTests(unittest.TestCase):
    def test_sample_end_to_end(self):
        incident = json.loads((DATA / "incidents" / "payment_incident.json").read_text())["incident"]
        r = run_investigation(LOG, incident=incident)
        self.assertEqual(r["hypotheses"][0]["category"], "db_connection_pool_exhaustion")
        self.assertEqual(r["incident_report"]["priority"], "P3")
        self.assertEqual(r["unclassified_log_templates"], [])
        self.assertTrue(any(m["critical"] for m in r["missing"]))
        json.dumps(r)

    def test_empty_log_and_unknown_error(self):
        self.assertEqual(run_investigation("")["hypotheses"], [])
        r = run_investigation("2025-03-14T11:00:00Z ERROR s: something odd")
        self.assertEqual(r["hypotheses"], [])
        self.assertEqual(len(r["unclassified_log_templates"]), 1)
        self.assertIsNone(r["incident_report"])

    def test_ai_unavailable_falls_back(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            r = run_investigation(LOG, use_ai=True)
        self.assertEqual(r["hypotheses"][0]["explanation"]["source"], "Safe Template Fallback")


REPORT = DATA


class ReportScenarioTests(unittest.TestCase):
    """Report sections 1.3, 7.12 and 7.13."""

    def run_it(self, **kw):
        args = {"commits": REPORT / "commits.json", "past_incidents": REPORT / "incidents.json"}
        args.update(kw)
        return run_investigation((REPORT / "sample_logs" / "report_scenario.log").read_text(), **args)

    def test_expected_ranking(self):
        r = self.run_it()
        top, second = r["hypotheses"]
        self.assertEqual((top["confidence"], second["confidence"]), (0.85, 0.30))
        self.assertEqual(top["suspect_commit"], "a1b2c3d4")
        self.assertTrue(top["deployed_before_onset"])
        kinds = [e["kind"] for e in r["evidence"] if e["id"] in top["evidence"]]
        self.assertEqual(kinds, ["log", "change", "history"])
        self.assertEqual(r["similar_incidents"][0]["id"], "INC-2041")
        self.assertEqual(r["log_analysis"]["failing_frame"]["file"], "payments/repository.py")
        self.assertTrue(any("metrics" in m["item"] for m in r["missing"]))

    def test_no_history_no_commits(self):
        r = self.run_it(commits=None, past_incidents=None)
        self.assertLess(r["hypotheses"][0]["confidence"], 0.5)
        self.assertTrue(any(m["critical"] for m in r["missing"]))

    def test_rollback_blocked_without_approval(self):
        actions = {a["key"]: a for a in self.run_it()["hypotheses"][0]["actions"]}
        self.assertEqual(actions["verify_deployment"]["status"], "allowed")
        self.assertEqual(actions["rollback_deployment"]["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
