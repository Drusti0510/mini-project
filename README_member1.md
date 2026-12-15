# AIRCAS - Member 1: Log Analysis and Stack Traces

**Branch:** `feature/log-analysis`  **Files owned:** `rca/logs.py`, `rca/stacktrace.py`
(plus the `LogEntry` / `Frame` part of `rca/models.py`, which the whole team shares).

Member 1 turns raw application logs into structured data for the rest of the pipeline.
It does **not** decide the root cause: log frequency describes what happened, it does not prove why.

## Quick start
```
python -m venv venv
venv\Scripts\activate            # Mac/Linux: source venv/bin/activate
pip install -r requirements.txt  # drain3 is optional
python make_sample_data.py       # regenerate the synthetic payment-service logs
python demo_member1.py           # print the Log Analysis result as JSON
python -m pytest                 # or: python -m unittest discover -s tests -v
```
Run on your own log: `python demo_member1.py path/to/app.log`

## Handover interface
| Function | Module | Returns |
|---|---|---|
| `parse_logs(raw_log_text)` | logs.py | `list[LogEntry]` |
| `parse_logs_with_report(raw_log_text)` | logs.py | `(entries, malformed_lines)` |
| `mine_templates(log_entries)` | logs.py | `TemplateSummary` (ranked `Template`s with counts) |
| `dominant_error_templates(summary)` | logs.py | top ERROR templates |
| `find_incident_onset(entries, summary)` | logs.py | UTC `datetime` or `None` |
| `estimate_onset(entries, summary)` | logs.py | `OnsetEstimate` (timestamp + explanation) |
| `severity_counts(entries)` | logs.py | `{"INFO": n, "WARN": n, "ERROR": n}` |
| `summarize_logs(raw_log_text)` | logs.py | JSON-compatible dict for the Log Analysis panel |
| `parse_stacktrace(trace_text)` | stacktrace.py | `list[Frame]` |
| `application_frames(frames)` | stacktrace.py | frames with library code removed |
| `innermost_application_frame(frames)` | stacktrace.py | one `Frame` or `None` |
| `find_failing_frame(entries)` | stacktrace.py | most common innermost app frame across ERROR traces |

## Data contracts
```
LogEntry: ts (UTC datetime), level (DEBUG/INFO/WARN/ERROR), service ("unknown" if absent), message, trace (str | None)
Frame:    file, line (0 if unknown), func
```

## Conventions other members must know
- **All timestamps are timezone-aware UTC.** Naive timestamps in logs are assumed to be UTC.
- **Stack frames are innermost first** (the frame where the exception was raised comes first), for both Python and Java.
- `WARNING` is normalised to `WARN`; `CRITICAL` / `FATAL` to `ERROR`.
- Template patterns use `<*>` for variable parts (e.g. `Timeout acquiring connection after <*>`).
- Malformed lines are never dropped silently: use `parse_logs_with_report` or read `malformed_lines` in `summarize_logs`.
- Library / framework frames are detected by heuristics (site-packages, `java.*`, Spring, Hikari, ...).
  Pass `app_prefixes=("/app/", "com.acme.")` to be explicit.

## Supported log formats
```
2025-03-14T11:58:24Z ERROR payment-service: message
2025-03-14 11:58:24,123 WARNING [payment-service] message
2025-03-14T17:28:24+05:30 INFO message
```
Stack-trace lines under an entry (Python `Traceback`, Java `at ...`, `Caused by:`) are attached to that entry's `trace`.
To support another format, edit the `_HEADER` regex in `logs.py`.

## How onset is estimated (explainable, not certain)
Take ERROR entries from the dominant error templates. The onset is the first such error that begins a burst
of at least 5 dominant errors within 300 s. Isolated earlier errors are ignored. If there is no burst, the
first ERROR entry is used. The result always carries a human-readable `reason`.

## Sample output (synthetic payment-service scenario)
From `data/expected/member1_sample_output.json`:
```
total_entries   : 179   (INFO 89, WARN 12, ERROR 78)
onset           : 2025-03-14T11:58:24+00:00  (error_burst)
failing_frame   : /app/payments/db.py:58 get_db_session
dominant ERROR templates:
  T1  30x  Database connection pool exhausted
  T2  24x  Timeout acquiring connection after <*>
  T3  16x  Payment failed order_id=<*> reason=db_unavailable
  T4   8x  Upstream returned HTTP <*> for POST /<*>/charge request_id=<*>
```
The sample is synthetic and was generated to match the project description. It is not a real production incident.

## Definition of done
- [x] Parses the sample logs into structured records
- [x] Reports severity counts and frequent error templates
- [x] Identifies the sample onset and extracts application stack frames
- [x] Returns the agreed data structures; tests for normal and malformed input
- [x] Does not claim log frequency alone proves the root cause
- [ ] Re-run tests with `drain3` installed (the fallback path is tested; the Drain3 path was written but not run in the original build environment)

## Files
```
rca/models.py        LogEntry, Frame
rca/logs.py          parsing, template mining, onset, summarize_logs
rca/stacktrace.py    Python/Java trace parsing, frame filtering
tests/               31 tests (parser, templates, onset, stack traces, fixture)
data/sample_logs/    payment_service.log, stacktrace_python.txt, stacktrace_java.txt, malformed.log
data/expected/       member1_sample_output.json  (fixture for Members 2, 3, 4)
make_sample_data.py  regenerates the synthetic sample data
demo_member1.py      prints/saves the Log Analysis output
```
