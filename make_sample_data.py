"""Generate the synthetic payment-service sample data used by Member 1's tests.

Matches the scenario in the project description: 179 entries
(89 INFO, 12 WARN, 78 ERROR), dominant failure onset 11:58:24 UTC.
Run:  python make_sample_data.py
"""
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = datetime(2025, 3, 14, tzinfo=timezone.utc)
SVC = "payment-service"
PY_TRACE = '''Traceback (most recent call last):
  File "/app/payments/service.py", line 142, in process_payment
    session = get_db_session()
  File "/app/payments/db.py", line 58, in get_db_session
    return engine.connect()
  File "/usr/local/lib/python3.11/site-packages/sqlalchemy/pool/impl.py", line 177, in _do_get
    raise exc.TimeoutError(
sqlalchemy.exc.TimeoutError: QueuePool limit of size 20 overflow 0 reached, connection timed out, timeout 30'''

JAVA_TRACE = '''java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms.
	at com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)
	at com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:197)
	at org.springframework.jdbc.datasource.DataSourceUtils.doGetConnection(DataSourceUtils.java:159)
	at com.acme.payments.repo.PaymentRepository.save(PaymentRepository.java:88)
	at com.acme.payments.service.PaymentService.process(PaymentService.java:41)
	at java.base/java.lang.Thread.run(Thread.java:833)'''


def t(h, m, s):
    return DAY.replace(hour=h, minute=m, second=s)


def fmt(ts, level, msg, trace=None):
    line = f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {level:<5} {SVC}: {msg}"
    return (ts, line + ("\n" + trace if trace else ""))


def main():
    rnd = random.Random(42)
    rows = []

    # 89 INFO: 11:30-12:10, plus a deployment marker
    rows.append(fmt(t(11, 50, 0), "INFO", "Service deployed version 2.4.1 (commit 9f3c2ab)"))
    for i in range(88):
        ts = t(11, 30, 0) + timedelta(seconds=rnd.randint(0, 40 * 60))
        kind = rnd.choice(["req", "ok", "health"])
        if kind == "req":
            rows.append(fmt(ts, "INFO", f"Payment request received order_id=ORD-{rnd.randint(1000, 9999)} amount={rnd.randint(5, 500)}.99"))
        elif kind == "ok":
            rows.append(fmt(ts, "INFO", f"Payment authorised order_id=ORD-{rnd.randint(1000, 9999)} in {rnd.randint(80, 400)}ms"))
        else:
            rows.append(fmt(ts, "INFO", "Health check OK"))

    # 12 WARN before the failure
    for i in range(12):
        ts = t(11, 55, 2) + timedelta(seconds=i * 17 + rnd.randint(0, 5))
        if i % 3 == 2:
            rows.append(fmt(ts, "WARN", f"Slow query detected: took {rnd.randint(1200, 3200)}ms"))
        else:
            used = 14 + i // 2
            rows.append(fmt(ts, "WARN", f"Connection pool usage high: {used * 5}% ({used}/20 connections in use)"))

    # 78 ERROR starting exactly 11:58:24 across four templates
    plan = (["pool"] * 30 + ["timeout"] * 24 + ["failed"] * 16 + ["upstream"] * 8)
    rnd.shuffle(plan)
    plan.remove("pool")
    plan.insert(0, "pool")  # first error is a dominant pattern
    start = t(11, 58, 24)
    for i, kind in enumerate(plan):
        ts = start + timedelta(seconds=int(i * 7.6))
        if kind == "pool":
            rows.append(fmt(ts, "ERROR", "Database connection pool exhausted", PY_TRACE))
        elif kind == "timeout":
            rows.append(fmt(ts, "ERROR", f"Timeout acquiring connection after {rnd.choice([30, 30, 45])}s"))
        elif kind == "failed":
            rows.append(fmt(ts, "ERROR", f"Payment failed order_id=ORD-{rnd.randint(1000, 9999)} reason=db_unavailable"))
        else:
            rows.append(fmt(ts, "ERROR", f"Upstream returned HTTP 503 for POST /v1/charge request_id={rnd.randint(100000, 999999)}"))

    rows.sort(key=lambda r: r[0])
    out = Path("data/sample_logs")
    out.mkdir(parents=True, exist_ok=True)
    (out / "payment_service.log").write_text("\n".join(r[1] for r in rows) + "\n")
    (out / "stacktrace_python.txt").write_text(PY_TRACE + "\n")
    (out / "stacktrace_java.txt").write_text(JAVA_TRACE + "\n")
    # small file with bad lines for malformed-input demos
    (out / "malformed.log").write_text(
        "this is not a log line\n"
        "2025-03-14T11:00:00Z INFO payment-service: ok\n"
        "2025-13-99T99:99:99Z ERROR payment-service: bad timestamp\n"
        "\n"
        "2025-03-14T11:00:05Z ERROR payment-service: boom\n"
        "Traceback (most recent call last):\n"
        '  File "/app/x.py", line 1, in f\n'
        "ValueError: x\n"
        "garbage after trace?? \n"
    )
    print(f"wrote {len(rows)} log entries to {out}")


if __name__ == "__main__":
    main()
