"""Rebuild the report's payment-service scenario (sections 1.3 and 7.11).

The report prints only parts of its data, so this is a synthetic RECONSTRUCTION: the counts,
the first error, the a1b2c3d diff and the INC-2041 root cause/fix follow the report; the rest
is filled in (deploy times and
diffs of the other commits are chosen to reproduce the report's 85% / 30%). Run:  python make_report_scenario.py
"""
import json
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent / "data"
START = datetime(2026, 10, 9, 11, 20)

TRACE = """Traceback (most recent call last):
  File "gunicorn/workers/sync.py", line 135, in handle
    self.handle_request(listener, req, client, addr)
  File "payments/api/charge.py", line 57, in charge
    order = repo.get_order(order_id)
  File "payments/repository.py", line 82, in get_order
    return self.db.session().query(Order).get(order_id)
  File "sqlalchemy/pool/impl.py", line 144, in _do_get
    raise exc.TimeoutError(
sqlalchemy.exc.TimeoutError: QueuePool limit of size 20 overflow 0 reached, connection timed out, timeout 30.00"""

CULPRIT = """diff --git a/payments/repository.py b/payments/repository.py
--- a/payments/repository.py
+++ b/payments/repository.py
@@ -80,14 +80,10 @@ class OrderRepository:
     def get_order(self, order_id):
-        session = self.db.session()
-        try:
-            return session.query(Order).get(order_id)
-        finally:
-            session.close()
+        # simplified: use the shared session helper
+        return self.db.session().query(Order).get(order_id)

     def list_orders(self, user_id):
         session = self.db.session()
"""

LOGGING = """diff --git a/payments/api/charge.py b/payments/api/charge.py
--- a/payments/api/charge.py
+++ b/payments/api/charge.py
@@ -55,4 +55,5 @@ def charge(order_id):
     repo = OrderRepository()
     try:
         order = repo.get_order(order_id)
+        log.info("charging order=%s", order_id)
"""


def main():
    rows = []

    def add(ts, level, msg):
        rows.append((ts, f"{ts:%Y-%m-%dT%H:%M:%SZ} {level} payment-service {msg}"))

    for i in range(89):
        add(START + timedelta(seconds=i * 33), "INFO", "Health check OK")
    for i in range(8):
        add(datetime(2026, 10, 9, 11, 52) + timedelta(seconds=i * 40), "WARN",
            f"Connection pool usage at {60 + i * 5}% ({12 + i}/20)")
    for i in range(4):
        add(datetime(2026, 10, 9, 11, 53) + timedelta(seconds=i * 60), "WARN",
            f"Retrying notification attempt={i + 1} order={24000 + i}")
    onset = datetime(2026, 10, 9, 11, 58, 24)
    for i in range(39):
        ts = onset + timedelta(seconds=i * 17)
        add(ts, "ERROR", "QueuePool limit of size 20 overflow 0 reached, connection timed out, "
                         "timeout 30.00\n" + TRACE)
        add(ts, "ERROR", f"Request {8075 + i} failed order={24225 + i} status=500")

    commits = [
        {"sha": "a1b2c3d4", "author": "dev1", "service": "payment-service",
         "message": "refactor: simplify OrderRepository session handling",
         "files": ["payments/repository.py"], "patch": CULPRIT,
         "committed_at": "2026-10-09T11:20:00Z", "deployed_at": "2026-10-09T11:42:00Z"},
        {"sha": "3e2f1a0b", "author": "dev2", "service": "payment-service",
         "message": "fix: log order id on charge failures",
         "files": ["payments/api/charge.py"], "patch": LOGGING,
         "committed_at": "2026-10-09T11:00:00Z", "deployed_at": "2026-10-09T11:40:00Z"},
        {"sha": "9c8d7e6f", "author": "dev3", "service": "payment-service",
         "message": "docs: update README", "files": ["README.md"], "patch": "",
         "committed_at": "2026-10-08T09:00:00Z", "deployed_at": "2026-10-08T09:30:00Z"},
    ]
    incidents = [
        {"id": "INC-2041", "title": "Payment DB pool exhausted after repository refactor",
         "symptoms": "payment-service sqlalchemy.exc.TimeoutError QueuePool limit of size reached, "
                     "connection timed out; request failed status=500",
         "root_cause": "Database connections leaked because session.close() was missing after a "
                       "repository refactor",
         "category": "db_connection_pool_exhaustion",
         "fix": "Rolled back the release; restored try/finally around sessions; added a pool-leak "
                "regression test"},
        {"id": "INC-1500", "title": "Search service out of memory",
         "symptoms": "OutOfMemoryError pods killed heap growth", "root_cause": "Unbounded cache",
         "category": "memory_exhaustion", "fix": "Bounded the cache"},
        {"id": "INC-1777", "title": "Missing environment variable after release",
         "symptoms": "KeyError on startup", "root_cause": "Config not added to deployment",
         "category": "config_error", "fix": "Added the variable"},
    ]
    (OUT / "sample_logs").mkdir(parents=True, exist_ok=True)
    rows.sort(key=lambda r: r[0])
    (OUT / "sample_logs" / "report_scenario.log").write_text("\n".join(r[1] for r in rows) + "\n")
    (OUT / "commits.json").write_text(json.dumps(commits, indent=2))
    (OUT / "incidents.json").write_text(json.dumps(incidents, indent=2))
    print(f"wrote {len(rows)} log entries to {OUT}")


if __name__ == "__main__":
    main()
