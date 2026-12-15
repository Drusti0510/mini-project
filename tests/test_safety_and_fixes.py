import shutil
import subprocess
import tempfile
import unittest
from dataclasses import fields
from pathlib import Path
from unittest import mock

from rca import llm, ranker
from rca.changes import commits_from_git, path_match
from rca.logs import parse_logs
from rca.models import Evidence, Hypothesis
from rca.safety import ACTIONS, GateContext, SafetyGate
from rca.stacktrace import parse_exception

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_logs"
OK = dict(deployment_verified=True, dry_run_reviewed=True, approver="on-call")


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.gate = SafetyGate(Path(tempfile.mkdtemp()) / "audit.jsonl")

    def check(self, key, ctx, conf=0.85, before=True):
        return self.gate.evaluate(ACTIONS[key], conf, before, "svc", ctx)

    def test_blocked_then_approval_then_allowed(self):
        self.assertEqual(self.check("rollback_deployment", GateContext()).status, "blocked")
        self.assertEqual(self.check("rollback_deployment",
                                    GateContext(deployment_verified=True)).status, "needs_approval")
        self.assertEqual(self.check("rollback_deployment", GateContext(**OK)).status, "allowed")
        self.assertEqual(self.check("rollback_deployment", GateContext(**OK), before=False).status,
                         "blocked")

    def test_high_risk_and_cooldown(self):
        self.assertEqual(self.check("rollback_db_migration", GateContext(**OK), 0.99).status, "blocked")
        ctx = GateContext(**OK)
        self.gate.execute(self.check("restart_service", ctx), "svc", ctx, runner=lambda c: "done")
        self.assertEqual(self.check("restart_service", GateContext(**OK)).status, "blocked")
        self.assertEqual(self.check("verify_deployment", GateContext()).status, "allowed")


class FixTests(unittest.TestCase):
    def test_path_match_needs_whole_segments(self):
        self.assertFalse(path_match("/app/payments/db.py", "b.py"))
        self.assertTrue(path_match("/app/payments/db.py", "payments/db.py"))

    def test_report_log_format(self):
        e = parse_logs("2026-10-09T11:58:24Z ERROR payment-service QueuePool limit")[0]
        self.assertEqual((e.service, e.message), ("payment-service", "QueuePool limit"))

    def test_exception_python_and_java(self):
        self.assertEqual(parse_exception((DATA / "stacktrace_python.txt").read_text())[0],
                         "sqlalchemy.exc.TimeoutError")
        self.assertEqual(parse_exception((DATA / "stacktrace_java.txt").read_text())[0],
                         "java.sql.SQLTransientConnectionException")

    def test_unavailable_not_rated_below_partial(self):
        self.assertEqual(ranker.classify_severity(
            {"service_status": "unavailable", "affected_users": 900}), "MEDIUM")

    def test_ai_must_cite_real_evidence(self):
        h, ev = {"evidence": ["E1"]}, [{"id": "E1", "summary": "x"}]
        self.assertFalse(llm.validate_explanation("because [E9]", ev, h)[0])
        self.assertFalse(llm.validate_explanation("no citation", ev, h)[0])
        self.assertTrue(llm.validate_explanation("because [E1]", ev, h)[0])

    def test_ai_cannot_invent_references_or_commands(self):
        h = {"title": "x", "evidence": ["E1"]}
        ev = [{"id": "E1", "summary": 'Commit a1b2c3d edits payments/repository.py', "ref": "a1b2c3d4"}]
        self.assertTrue(llm.validate_explanation("[E1] a1b2c3d changed payments/repository.py", ev, h)[0])
        for bad in ("INC-9999", "deadbee1", "billing.py", "run kubectl"):
            self.assertFalse(llm.validate_explanation("[E1] " + bad, ev, h)[0], bad)

    def test_explain_accepts_ranked_list_and_gaps(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            out = llm.explain_investigation(
                [{"title": "x", "evidence": ["E1"]}], [{"id": "E1", "summary": "s"}],
                [{"item": "No metrics supplied"}])
        self.assertIn("No metrics supplied", out["explanation"])
        self.assertIn("heuristic", out["explanation"])

    def test_output_covers_shared_contract(self):
        evidence, hyps = ranker.build_hypotheses(
            [{"cause": "c", "matches": 3, "summary": "s"}], [], [])
        self.assertLessEqual({f.name for f in fields(Evidence)}, set(evidence[0]))
        self.assertLessEqual({f.name for f in fields(Hypothesis)}, set(hyps[0]))

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_reads_real_git_history(self):
        repo = tempfile.mkdtemp()
        def git(*a):
            subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t",
                            "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)
        git("init")
        Path(repo, "db.py").write_text("session.close()\n")
        git("add", ".")
        git("commit", "-m", "add db")
        c = commits_from_git(repo, "1 year ago")[0]
        self.assertEqual(c.files, ["db.py"])
        self.assertIn("session.close()", c.patch)


if __name__ == "__main__":
    unittest.main()
