import unittest
from pathlib import Path

from rca.models import Frame
from rca.stacktrace import (parse_stacktrace, innermost_application_frame, application_frames,
                            is_library_frame, find_failing_frame, find_top_failing_frames, parse_exception)
from rca.logs import parse_logs, summarize_logs

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_logs"


class PythonTraceTests(unittest.TestCase):
    def setUp(self):
        self.frames = parse_stacktrace((DATA / "stacktrace_python.txt").read_text())

    def test_frames_extracted_innermost_first(self):
        self.assertEqual(len(self.frames), 3)
        self.assertEqual(self.frames[0], Frame("/usr/local/lib/python3.11/site-packages/sqlalchemy/pool/impl.py", 177, "_do_get"))
        self.assertEqual(self.frames[-1], Frame("/app/payments/service.py", 142, "process_payment"))

    def test_library_frames_filtered(self):
        self.assertEqual(len(application_frames(self.frames)), 2)

    def test_innermost_application_frame(self):
        self.assertEqual(innermost_application_frame(self.frames), Frame("/app/payments/db.py", 58, "get_db_session"))

    def test_chained_exceptions_use_last_block_first(self):
        text = ('Traceback (most recent call last):\n  File "/app/a.py", line 1, in a\n'
                "KeyError: 'x'\n\nDuring handling of the above exception, another exception occurred:\n\n"
                'Traceback (most recent call last):\n  File "/app/b.py", line 2, in b\n  File "/app/c.py", line 3, in c\n'
                "RuntimeError: y\n")
        self.assertEqual([f.func for f in parse_stacktrace(text)], ["c", "b", "a"])


class JavaTraceTests(unittest.TestCase):
    def setUp(self):
        self.frames = parse_stacktrace((DATA / "stacktrace_java.txt").read_text())

    def test_frames_extracted(self):
        self.assertEqual(self.frames[0], Frame("HikariPool.java", 696, "com.zaxxer.hikari.pool.HikariPool.createTimeoutException"))
        self.assertEqual(self.frames[-1].func, "java.lang.Thread.run")  # module prefix removed

    def test_innermost_application_frame(self):
        fr = innermost_application_frame(self.frames)
        self.assertEqual((fr.file, fr.line), ("PaymentRepository.java", 88))

    def test_custom_app_prefix(self):
        fr = innermost_application_frame(self.frames, app_prefixes=("com.acme.payments.service",))
        self.assertEqual(fr.func, "com.acme.payments.service.PaymentService.process")

    def test_native_method_has_line_zero(self):
        fr = parse_stacktrace("\tat java.base/jdk.internal.misc.Unsafe.park(Native Method)")[0]
        self.assertEqual((fr.file, fr.line), ("Native Method", 0))


class RobustnessTests(unittest.TestCase):
    def test_garbage_and_empty(self):
        self.assertEqual(parse_stacktrace(""), [])
        self.assertEqual(parse_stacktrace(None), [])
        self.assertEqual(parse_stacktrace("hello\nworld\n  not a frame"), [])

    def test_no_application_frame(self):
        self.assertIsNone(innermost_application_frame([Frame("/x/site-packages/y.py", 1, "f")]))
        self.assertTrue(is_library_frame(Frame("<frozen importlib._bootstrap>", 1, "f")))

    def test_find_failing_frame_from_log(self):
        es = parse_logs((DATA / "payment_service.log").read_text())
        self.assertEqual(find_failing_frame(es).file, "/app/payments/db.py")
        self.assertIsNone(find_failing_frame(parse_logs("2025-03-14T11:00:00Z ERROR s: no trace")))


class NodeAndGoTraceTests(unittest.TestCase):
    def test_node_stacktrace_innermost_first_and_library_filtered(self):
        trace = (
            "TimeoutError: Connection pool timeout\n"
            "    at processTicksAndRejections (node:internal/process/task_queues:95:5)\n"
            "    at Pool.acquire (/app/node_modules/pg-pool/index.js:210:11)\n"
            "    at async ChargeService.charge (/app/src/services/charge.ts:88:11)\n"
            "    at /app/src/routes/pay.js:19:5\n"
        )
        frames = parse_stacktrace(trace)
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[0].func, "processTicksAndRejections")
        self.assertEqual(frames[3], Frame("/app/src/routes/pay.js", 19, "<anonymous>"))
        app = application_frames(frames)
        self.assertEqual([f.file for f in app], ["/app/src/services/charge.ts", "/app/src/routes/pay.js"])
        self.assertEqual(innermost_application_frame(frames).line, 88)
        self.assertEqual(parse_exception(trace)[0], "TimeoutError")

    def test_go_stacktrace_innermost_first_and_library_filtered(self):
        trace = (
            "panic: runtime error: nil pointer dereference\n"
            "goroutine 1 [running]:\n"
            "runtime.panicmem()\n"
            "\t/usr/local/go/src/runtime/panic.go:261 +0x4f\n"
            "main.processPayment(0xc0001a2000)\n"
            "\t/app/payments/service.go:88 +0x1a5\n"
            "github.com/acme/pay/repo.(*OrderRepo).GetOrder(0xc0001)\n"
            "\t/app/payments/repo.go:42 +0x5c\n"
            "net/http.(*conn).serve(0xc0001b4000)\n"
            "\t/usr/local/go/src/net/http/server.go:1990 +0x385\n"
        )
        frames = parse_stacktrace(trace)
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[1], Frame("/app/payments/service.go", 88, "main.processPayment"))
        app = application_frames(frames)
        self.assertEqual([f.file for f in app], ["/app/payments/service.go", "/app/payments/repo.go"])
        self.assertEqual(parse_exception(trace)[0], "panic")

    def test_top_3_failing_frames_across_all_error_traces(self):
        raw = "\n".join([
            # Trace 1 (1x)
            "2026-10-09T11:58:00Z ERROR api: failed a",
            "    at authCheck (/app/auth.js:10:3)",
            # Trace 2..5 (4x)
            *[
                "2026-10-09T11:58:10Z ERROR api: failed b\n"
                "    at charge (/app/charge.js:88:5)"
                for _ in range(4)
            ],
            # Trace 6..8 (3x)
            *[
                "2026-10-09T11:58:20Z ERROR api: failed c\n"
                "    at saveOrder (/app/repo.js:42:9)"
                for _ in range(3)
            ],
            # Trace 9..10 (2x)
            *[
                "2026-10-09T11:58:30Z ERROR api: failed d\n"
                "    at notify (/app/notify.js:15:2)"
                for _ in range(2)
            ],
        ])
        entries = parse_logs(raw)
        top3 = find_top_failing_frames(entries, top_n=3)
        self.assertEqual(
            [(fr.file, cnt) for fr, cnt in top3],
            [("/app/charge.js", 4), ("/app/repo.js", 3), ("/app/notify.js", 2)],
        )
        summary = summarize_logs(raw)
        self.assertEqual(len(summary["top_failing_frames"]), 3)
        self.assertEqual(summary["top_failing_frames"][0]["file"], "/app/charge.js")
        self.assertEqual(summary["top_failing_frames"][0]["count"], 4)


if __name__ == "__main__":
    unittest.main()
