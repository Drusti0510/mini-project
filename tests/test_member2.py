"""Member 2 tests. Put in tests/. Run: python -m pytest -q tests/test_member2.py"""
from datetime import datetime, timezone

import pytest

from rca.changes import load_commits, parse_patch, path_match, score_commits
from rca.history import load_incidents, retrieve_similar_incidents
from rca.models import Frame

ONSET = datetime(2026, 10, 9, 11, 58, 24, tzinfo=timezone.utc)
FRAMES = [Frame("payments/repository.py", 82, "get_order"),
          Frame("payments/api/charge.py", 57, "charge")]

CULPRIT_PATCH = """diff --git a/payments/repository.py b/payments/repository.py
--- a/payments/repository.py
+++ b/payments/repository.py
@@ -80,14 +80,10 @@ class OrderRepository:
     def get_order(self, order_id):
-        session = self.db.session()
-        try:
-            return session.query(Order).get(order_id)
-        finally:
-            session.close()
+        # simplified
+        return self.db.session().query(Order).get(order_id)
     def list_orders(self, user_id):
"""

COMMITS = [
    {"sha": "a1b2c3d4", "author": "x", "message": "refactor: simplify OrderRepository session handling",
     "files": ["payments/repository.py"], "patch": CULPRIT_PATCH,
     "committed_at": "2026-10-09T11:30:00Z", "deployed_at": "2026-10-09T11:42:00Z",
     "service": "payment-service"},
    {"sha": "3e2f1a0b", "author": "y", "message": "fix: log order id on charge failures",
     "files": ["payments/api/charge.py"], "patch": "",
     "committed_at": "2026-10-09T10:00:00Z", "deployed_at": None, "service": "payment-service"},
    {"sha": "ffff0000", "author": "z", "message": "docs: update README",
     "files": ["README.md"], "patch": "", "committed_at": "2026-10-08T09:00:00Z",
     "deployed_at": "2026-10-08T09:30:00Z", "service": "payment-service"},
    {"sha": "late0001", "author": "z", "message": "refactor repo again",
     "files": ["payments/repository.py"], "patch": CULPRIT_PATCH,
     "committed_at": "2026-10-09T12:10:00Z", "deployed_at": "2026-10-09T12:15:00Z",
     "service": "payment-service"},
]

INCIDENTS = [
    {"id": "INC-2041", "title": "Payment DB pool exhausted after repository refactor",
     "symptoms": "QueuePool limit reached connection timed out 500 errors on charge",
     "root_cause": "Database connections leaked because session.close() was missing",
     "category": "db_connection_pool_exhaustion", "fix": "Rolled back; restored try/finally"},
    {"id": "INC-1500", "title": "Search service OOM",
     "symptoms": "OutOfMemoryError pods killed heap growth",
     "root_cause": "Unbounded cache", "category": "memory_exhaustion", "fix": "Bounded cache"},
]


def test_patch_parser_finds_removed_cleanup():
    p = parse_patch(CULPRIT_PATCH)["payments/repository.py"]
    assert any("close()" in l for l in p["removed"])
    assert 81 in p["touched"] or 82 in p["touched"]


def test_path_match_java_basename():
    assert path_match("Foo.java", "src/main/Foo.java")
    assert not path_match("Foo.java", "src/main/FooBar.java")


def test_culprit_ranks_first_with_all_components():
    scores = score_commits(load_commits(COMMITS), FRAMES, ONSET)
    top = scores[0]
    assert top.commit.sha == "a1b2c3d4"
    assert top.file_overlap == 1.0 and top.line_overlap == 1.0
    assert top.cleanup_signal == 1.0 and top.removes_cleanup
    assert top.deployed_before_onset is True
    assert round(top.minutes_before_onset) == 16
    assert top.score >= 0.35


def test_late_deploy_is_discounted():
    scores = {s.commit.sha: s for s in score_commits(load_commits(COMMITS), FRAMES, ONSET)}
    assert scores["late0001"].deployed_before_onset is False
    assert scores["late0001"].score < 0.3


def test_missing_data_is_flagged_not_guessed():
    scores = {s.commit.sha: s for s in score_commits(load_commits(COMMITS), FRAMES, ONSET)}
    gaps = " ".join(scores["3e2f1a0b"].missing)
    assert "deploy time" in gaps and "patch" in gaps
    assert scores["3e2f1a0b"].deployed_before_onset is None


def test_unrelated_commit_scores_low():
    scores = {s.commit.sha: s for s in score_commits(load_commits(COMMITS), FRAMES, ONSET)}
    assert scores["ffff0000"].score < scores["a1b2c3d4"].score


def test_loader_rejects_bad_commit():
    with pytest.raises(ValueError):
        load_commits([{"sha": "x"}])


def test_similar_incident_ranked_first():
    inc = load_incidents(INCIDENTS)
    hits = retrieve_similar_incidents(
        "payment-service QueuePool limit of size reached connection timed out", inc)
    assert hits and hits[0].incident.id == "INC-2041"
    assert all(h.incident.id != "INC-1500" for h in hits[:1])


def test_no_match_returns_empty():
    assert retrieve_similar_incidents("zzzz qqqq", load_incidents(INCIDENTS)) == []


def test_loader_rejects_bad_incident():
    with pytest.raises(ValueError):
        load_incidents([{"id": "I1", "title": "t"}])
