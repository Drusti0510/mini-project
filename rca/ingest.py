"""Multi-format log ingestion and UTC normalization (Part 1).

Accepts:
- Standard text logs (ISO timestamps + level + optional service + message)
- Text logs with numeric Unix epoch timestamps (s, ms, us, ns)
- JSON Lines (NDJSON / JSONL)
- CSV files (with header row)

Normalizes all valid entries into the standard UTC text format that
`rca.logs.parse_logs_with_report` already reads, keeping multi-line stack
traces attached under their parent error entry. Never opens files or URLs
from raw string input.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

_ISO_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b:?"
    r"\s*(?:\[(?P<svc>[^\]]+)\]|(?P<svc2>[A-Za-z][\w.\-]*):(?=\s|$)|(?P<svc3>[A-Za-z][\w.\-]*-service)(?=\s))?"
    r"\s*(?P<msg>.*)$",
    re.IGNORECASE,
)

_NUM_HEADER = re.compile(
    r"^(?P<ts>\d{9,19}(?:\.\d+)?)"
    r"\s+(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b:?"
    r"\s*(?:\[(?P<svc>[^\]]+)\]|(?P<svc2>[A-Za-z][\w.\-]*):(?=\s|$)|(?P<svc3>[A-Za-z][\w.\-]*-service)(?=\s))?"
    r"\s*(?P<msg>.*)$",
    re.IGNORECASE,
)

_TRACE_CONT = re.compile(
    r"^(?:\s+\S|Traceback \(most recent call last\):|Caused by:|panic:|goroutine \d+\b.*:|[\w./*()-]+\([^)\n]*\)\s*$|[\w.$]+(?:Exception|Error)(?::|$))"
)

_LEVEL_MAP = {
    "WARNING": "WARN",
    "CRITICAL": "ERROR",
    "FATAL": "ERROR",
    "TRACE": "DEBUG",
}
_VALID_LEVELS = {"DEBUG", "INFO", "WARN", "ERROR"}

_TS_KEYS = ("timestamp", "ts", "time", "@timestamp", "datetime", "created_at", "date")
_LEVEL_KEYS = ("level", "severity", "lvl", "log_level", "levelname")
_SVC_KEYS = ("service", "svc", "service_name", "app", "logger", "component")
_MSG_KEYS = ("message", "msg", "log", "text", "body")
_TRACE_KEYS = ("trace", "stack", "stacktrace", "traceback", "exc_info", "stack_trace")


@dataclass
class UnreadableLine:
    line_no: int
    text: str
    reason: str

    def to_dict(self) -> dict:
        return {"line_no": self.line_no, "text": self.text, "reason": self.reason}


@dataclass
class IngestResult:
    text: str
    detected_format: str              # "text" | "numeric_text" | "jsonl" | "csv" | "mixed" | "unknown"
    total_lines: int
    parsed_records: int
    unreadable_lines: list[UnreadableLine] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "detected_format": self.detected_format,
            "total_lines": self.total_lines,
            "parsed_records": self.parsed_records,
            "unreadable_count": len(self.unreadable_lines),
            "unreadable_lines": [u.to_dict() for u in self.unreadable_lines],
            "summary": self.summary,
        }


def parse_timestamp_utc(value: Any) -> datetime:
    """Parse an ISO-8601 string or numeric Unix timestamp into UTC datetime."""
    if isinstance(value, bool) or value is None:
        raise ValueError("missing timestamp")

    if isinstance(value, (int, float)):
        num = float(value)
    else:
        s = str(value).strip()
        if not s:
            raise ValueError("empty timestamp")
        if re.fullmatch(r"\d+(?:\.\d+)?", s):
            num = float(s)
        else:
            s = s.replace(",", ".").replace(" ", "T", 1)
            if s.endswith(("Z", "z")):
                s = s[:-1] + "+00:00"
            s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
            s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)

    # Numeric epoch scaling: ns (>=1e17), us (>=1e14), ms (>=1e11), s (>=1e8)
    if num < 1e8:
        raise ValueError(f"numeric timestamp out of range: {value}")
    if num >= 1e17:
        secs = num / 1e9
    elif num >= 1e14:
        secs = num / 1e6
    elif num >= 1e11:
        secs = num / 1e3
    else:
        secs = num
    return datetime.fromtimestamp(secs, tz=timezone.utc)


def _format_utc(dt: datetime) -> str:
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_level(raw: Any) -> str:
    if raw is None:
        raise ValueError("missing level")
    lv = str(raw).strip().upper()
    lv = _LEVEL_MAP.get(lv, lv)
    if lv not in _VALID_LEVELS:
        raise ValueError(f"unrecognised level '{raw}'")
    return lv


def _pick(obj: dict[str, Any], keys: tuple[str, ...]) -> Any:
    lowered = {str(k).strip().lower(): v for k, v in obj.items()}
    for k in keys:
        if k in lowered and lowered[k] not in (None, ""):
            return lowered[k]
    return None


def _format_entry(ts: datetime, level: str, service: str, message: str, trace: str = "") -> str:
    svc = (service or "").strip() or "unknown"
    msg_lines = [ln.rstrip() for ln in str(message).splitlines()]
    first_msg = msg_lines[0].strip() if msg_lines else ""
    extra_from_msg = [ln for ln in msg_lines[1:] if ln.strip()]
    trace_lines = [ln.rstrip() for ln in str(trace).splitlines() if ln.strip()] if trace else []

    out = [f"{_format_utc(ts)} {level} {svc}: {first_msg}"]
    for ln in extra_from_msg + trace_lines:
        out.append(ln if ln.startswith((" ", "\t")) or _TRACE_CONT.match(ln) else f"  {ln}")
    return "\n".join(out)


def _looks_like_csv(lines: list[str]) -> bool:
    non_empty = [ln for ln in lines if ln.strip()]
    if len(non_empty) < 2:
        return False
    first = non_empty[0].strip()
    if first.startswith("{") or _ISO_HEADER.match(first) or _NUM_HEADER.match(first):
        return False
    try:
        cols = [c.strip().lower() for c in next(csv.reader([first]))]
    except Exception:
        return False
    if len(cols) < 2:
        return False
    has_ts = any(c in _TS_KEYS for c in cols)
    has_msg_or_lvl = any(c in _MSG_KEYS or c in _LEVEL_KEYS for c in cols)
    return has_ts and has_msg_or_lvl


def _ingest_csv(raw_text: str) -> IngestResult:
    rows_text = raw_text.splitlines()
    total_lines = len([ln for ln in rows_text if ln.strip()])
    reader = csv.reader(io.StringIO(raw_text))
    try:
        header = [c.strip().lower() for c in next(reader)]
    except StopIteration:
        return IngestResult("", "unknown", 0, 0, [], "Empty input; no logs found.")

    out_blocks: list[str] = []
    unreadable: list[UnreadableLine] = []

    for row_idx, row in enumerate(reader, start=2):
        if not any(cell.strip() for cell in row):
            continue
        # Handle raw split stack-trace continuation lines that appear outside CSV columns
        if len(row) == 1 and out_blocks and _TRACE_CONT.match(row[0]):
            out_blocks[-1] += "\n" + row[0].rstrip()
            continue
        if len(row) != len(header):
            unreadable.append(UnreadableLine(row_idx, ",".join(row), "column count does not match CSV header"))
            continue
        rec = dict(zip(header, row))
        ts_raw = _pick(rec, _TS_KEYS)
        lvl_raw = _pick(rec, _LEVEL_KEYS)
        svc_raw = _pick(rec, _SVC_KEYS) or "unknown"
        msg_raw = _pick(rec, _MSG_KEYS)
        trace_raw = _pick(rec, _TRACE_KEYS) or ""
        if msg_raw is None:
            unreadable.append(UnreadableLine(row_idx, ",".join(row), "missing message column"))
            continue
        try:
            ts = parse_timestamp_utc(ts_raw)
            lvl = _normalize_level(lvl_raw)
        except ValueError as exc:
            unreadable.append(UnreadableLine(row_idx, ",".join(row), str(exc)))
            continue
        out_blocks.append(_format_entry(ts, lvl, str(svc_raw), str(msg_raw), str(trace_raw)))

    summary = _build_summary("csv", len(out_blocks), unreadable)
    fmt = "csv" if out_blocks else "unknown"
    return IngestResult("\n".join(out_blocks), fmt, total_lines, len(out_blocks), unreadable, summary)


def _build_summary(fmt: str, parsed: int, unreadable: list[UnreadableLine]) -> str:
    if parsed == 0:
        return f"Could not read any valid log entries ({len(unreadable)} unreadable lines)."
    if unreadable:
        return f"Detected {fmt} logs: parsed {parsed} entries, {len(unreadable)} unreadable line(s)."
    return f"Detected {fmt} logs: parsed {parsed} entries with no unreadable lines."


def _ingest_json_array(raw_text: str) -> Optional[IngestResult]:
    """Parse a JSON array of log objects or {"logs": [...]} / {"entries": [...]}."""
    stripped = raw_text.strip()
    if not (stripped.startswith("[") or (stripped.startswith("{") and "\n" in stripped)):
        # Single-line JSON object is handled by the JSONL loop
        if not stripped.startswith("["):
            return None
    try:
        loaded = json.loads(stripped)
    except Exception:
        return None

    if isinstance(loaded, dict):
        for key in ("logs", "entries", "records", "events"):
            if isinstance(loaded.get(key), list):
                loaded = loaded[key]
                break
        else:
            return None
    if not isinstance(loaded, list):
        return None

    out_blocks: list[str] = []
    unreadable: list[UnreadableLine] = []
    for idx, obj in enumerate(loaded, start=1):
        if not isinstance(obj, dict):
            unreadable.append(UnreadableLine(idx, str(obj), "JSON array item is not an object"))
            continue
        ts_raw = _pick(obj, _TS_KEYS)
        lvl_raw = _pick(obj, _LEVEL_KEYS)
        svc_raw = _pick(obj, _SVC_KEYS) or "unknown"
        msg_raw = _pick(obj, _MSG_KEYS)
        trace_raw = _pick(obj, _TRACE_KEYS) or ""
        if msg_raw is None:
            unreadable.append(UnreadableLine(idx, json.dumps(obj), "JSON object missing message field"))
            continue
        try:
            ts = parse_timestamp_utc(ts_raw)
            lvl = _normalize_level(lvl_raw)
        except ValueError as exc:
            unreadable.append(UnreadableLine(idx, json.dumps(obj), str(exc)))
            continue
        out_blocks.append(_format_entry(ts, lvl, str(svc_raw), str(msg_raw), str(trace_raw)))

    fmt = "json" if out_blocks else "unknown"
    summary = _build_summary("json", len(out_blocks), unreadable)
    return IngestResult("\n".join(out_blocks), fmt, len(loaded), len(out_blocks), unreadable, summary)


def ingest_logs(raw_text: Optional[str]) -> IngestResult:
    """Detect format, normalize timestamps to UTC, join split traces, and report errors."""
    if not raw_text or not raw_text.strip():
        return IngestResult("", "unknown", 0, 0, [], "No log text provided.")

    json_array_res = _ingest_json_array(raw_text)
    if json_array_res is not None:
        return json_array_res

    lines = raw_text.splitlines()
    if _looks_like_csv(lines):
        return _ingest_csv(raw_text)

    out_blocks: list[str] = []
    unreadable: list[UnreadableLine] = []
    seen_styles: set[str] = set()
    non_empty = 0

    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        non_empty += 1
        stripped = line.strip()

        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError("JSON line is not an object")
            except Exception:
                if out_blocks and _TRACE_CONT.match(line):
                    out_blocks[-1] += "\n" + line.rstrip()
                else:
                    unreadable.append(UnreadableLine(line_no, line, "invalid JSON object"))
                continue

            ts_raw = _pick(obj, _TS_KEYS)
            lvl_raw = _pick(obj, _LEVEL_KEYS)
            svc_raw = _pick(obj, _SVC_KEYS) or "unknown"
            msg_raw = _pick(obj, _MSG_KEYS)
            trace_raw = _pick(obj, _TRACE_KEYS) or ""

            # Split trace chunk stored as JSON line without its own timestamp
            if ts_raw is None and msg_raw is not None and out_blocks and _TRACE_CONT.match(str(msg_raw)):
                out_blocks[-1] += "\n" + str(msg_raw).rstrip()
                continue

            if msg_raw is None:
                unreadable.append(UnreadableLine(line_no, line, "JSON object missing message field"))
                continue
            try:
                ts = parse_timestamp_utc(ts_raw)
                lvl = _normalize_level(lvl_raw)
            except ValueError as exc:
                unreadable.append(UnreadableLine(line_no, line, str(exc)))
                continue

            seen_styles.add("jsonl")
            out_blocks.append(_format_entry(ts, lvl, str(svc_raw), str(msg_raw), str(trace_raw)))
            continue

        m_iso = _ISO_HEADER.match(line)
        if m_iso:
            try:
                ts = parse_timestamp_utc(m_iso["ts"])
            except ValueError:
                unreadable.append(UnreadableLine(line_no, line, "invalid timestamp"))
                continue
            lvl = _normalize_level(m_iso["level"])
            svc = (m_iso["svc"] or m_iso["svc2"] or m_iso["svc3"] or "unknown").strip()
            seen_styles.add("text")
            out_blocks.append(_format_entry(ts, lvl, svc, m_iso["msg"].strip()))
            continue

        m_num = _NUM_HEADER.match(line)
        if m_num:
            try:
                ts = parse_timestamp_utc(m_num["ts"])
            except ValueError:
                unreadable.append(UnreadableLine(line_no, line, "invalid numeric timestamp"))
                continue
            lvl = _normalize_level(m_num["level"])
            svc = (m_num["svc"] or m_num["svc2"] or m_num["svc3"] or "unknown").strip()
            seen_styles.add("numeric_text")
            out_blocks.append(_format_entry(ts, lvl, svc, m_num["msg"].strip()))
            continue

        if out_blocks and _TRACE_CONT.match(line):
            out_blocks[-1] += "\n" + line.rstrip()
            continue

        unreadable.append(UnreadableLine(line_no, line, "unrecognised line format"))

    if not seen_styles:
        fmt = "unknown"
    elif len(seen_styles) == 1:
        fmt = next(iter(seen_styles))
    else:
        fmt = "mixed"

    summary = _build_summary(fmt, len(out_blocks), unreadable)
    return IngestResult("\n".join(out_blocks), fmt, non_empty, len(out_blocks), unreadable, summary)
