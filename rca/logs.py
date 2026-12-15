"""Log parsing, template mining and incident-onset estimation (Member 1).

Public interface (handover to the rest of the team):
    parse_logs(raw_log_text)            -> list[LogEntry]
    mine_templates(log_entries)         -> TemplateSummary
    parse_stacktrace(trace_text)        -> list[Frame]      (see stacktrace.py)
    find_incident_onset(entries, tmpls) -> datetime | None

This module describes *what the logs show*. It never decides the root cause:
log frequency alone does not prove causation.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from .models import LogEntry
from .stacktrace import (
    application_frames,
    find_failing_frame,
    find_top_failing_frames,
    parse_stacktrace,
)

try:  # Drain3 is optional: a regex fallback is always available
    from drain3 import TemplateMiner
    from drain3.template_miner_config import TemplateMinerConfig
    _HAS_DRAIN3 = True
except Exception:  # pragma: no cover - depends on environment
    _HAS_DRAIN3 = False

# --------------------------------------------------------------------------
# 1. Parsing
# --------------------------------------------------------------------------
# Supported header shapes (service optional):
#   2025-03-14T11:58:24Z ERROR payment-service: message
#   2025-03-14 11:58:24,123 WARNING [payment-service] message
#   2025-03-14T17:28:24+05:30 INFO message
_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b:?"
    r"\s*(?:\[(?P<svc>[^\]]+)\]|(?P<svc2>[A-Za-z][\w.\-]*):(?=\s|$)|(?P<svc3>[A-Za-z][\w.\-]*-service)(?=\s))?"
    r"\s*(?P<msg>.*)$",
    re.IGNORECASE,
)
_LEVEL_MAP = {"WARNING": "WARN", "CRITICAL": "ERROR", "FATAL": "ERROR", "TRACE": "DEBUG"}
_TRACE_CONT = re.compile(
    r"^(?:\s+\S|Traceback \(most recent call last\):|Caused by:|panic:|goroutine \d+\b.*:|[\w./*()-]+\([^)\n]*\)\s*$|[\w.$]+(?:Exception|Error)(?::|$))"
)


@dataclass
class MalformedLine:
    line_no: int
    text: str
    reason: str


def _parse_ts(raw: str) -> datetime:
    """Parse a timestamp string and return a timezone-aware UTC datetime.

    Timestamps with no offset are assumed to already be UTC.
    """
    s = raw.strip().replace(",", ".").replace(" ", "T", 1)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)  # +0530 -> +05:30
    # pad / trim fractional seconds to 6 digits for fromisoformat on old Pythons
    s = re.sub(
        r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s, count=1
    )
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_logs_with_report(raw_log_text: str) -> tuple[list[LogEntry], list[MalformedLine]]:
    """Parse raw log text. Returns (entries, malformed_lines). Never raises.

    * Lines that continue a stack trace are attached to the previous entry's
      `trace` field.
    * Anything else that cannot be parsed is reported, not dropped silently.
    """
    entries: list[LogEntry] = []
    malformed: list[MalformedLine] = []
    trace_buf: list[str] = []

    def flush_trace() -> None:
        if trace_buf and entries:
            entries[-1].trace = "\n".join(trace_buf)
        trace_buf.clear()

    for n, line in enumerate((raw_log_text or "").splitlines(), start=1):
        if not line.strip():
            continue
        m = _HEADER.match(line)
        if m:
            flush_trace()
            try:
                ts = _parse_ts(m["ts"])
            except ValueError:
                malformed.append(MalformedLine(n, line, "invalid timestamp"))
                continue
            level = m["level"].upper()
            level = _LEVEL_MAP.get(level, level)
            service = (m["svc"] or m["svc2"] or m["svc3"] or "unknown").strip()
            entries.append(LogEntry(ts=ts, level=level, service=service, message=m["msg"].strip()))
        elif entries and _TRACE_CONT.match(line):
            trace_buf.append(line.rstrip())
        else:
            malformed.append(MalformedLine(n, line, "unrecognised line format"))
    flush_trace()
    return entries, malformed


def parse_logs(raw_log_text: str) -> list[LogEntry]:
    """Parse raw log text into LogEntry objects (malformed lines are skipped;
    use parse_logs_with_report to see them)."""
    return parse_logs_with_report(raw_log_text)[0]


def severity_counts(entries: Iterable[LogEntry]) -> dict:
    c = Counter(e.level for e in entries)
    out = {"INFO": c.get("INFO", 0), "WARN": c.get("WARN", 0), "ERROR": c.get("ERROR", 0)}
    other = sum(v for k, v in c.items() if k not in out)
    if other:
        out["OTHER"] = other
    return out


# --------------------------------------------------------------------------
# 2. Template mining
# --------------------------------------------------------------------------
_MASKS = [
    (re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"), "<*>"),  # UUID
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<*>"),                    # IPv4
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<*>"),                                       # hex
    (re.compile(r"\"[^\"]*\"|'[^']*'"), "<*>"),                                       # quoted
    (re.compile(r"\b[A-Za-z]*[-_]?\d+(?:[.:]\d+)*[A-Za-z%]*\b"), "<*>"),              # ids, numbers, 30s, 85%
]
_LEVEL_WEIGHT = {"ERROR": 3, "WARN": 2, "INFO": 1}


def normalize_message(message: str) -> str:
    """Regex fallback: replace variable parts (ids, numbers, IPs...) with <*>."""
    out = message
    for rx, repl in _MASKS:
        out = rx.sub(repl, out)
    return re.sub(r"\s+", " ", out).strip()


@dataclass
class Template:
    template_id: str                  # T1, T2, ... (rank order)
    pattern: str                      # e.g. "Timeout acquiring connection after <*>"
    count: int
    level: str                        # most severe level seen for this template
    level_counts: dict
    first_seen: datetime
    last_seen: datetime
    example: str
    entry_indices: list = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        return {
            "template_id": self.template_id, "pattern": self.pattern, "count": self.count,
            "level": self.level, "level_counts": self.level_counts,
            "first_seen": self.first_seen.isoformat(), "last_seen": self.last_seen.isoformat(),
            "example": self.example,
        }


@dataclass
class TemplateSummary:
    total_entries: int
    severity_counts: dict
    method: str                       # "drain3" or "regex"
    templates: list                   # ranked: ERROR first, then by count

    def error_templates(self) -> list:
        return [t for t in self.templates if t.level_counts.get("ERROR", 0) > 0]

    def by_level(self) -> dict:
        """Templates split by their most severe level: {"ERROR": [...], "WARN": [...], "INFO": [...]}."""
        out: dict = {"ERROR": [], "WARN": [], "INFO": []}
        for t in self.templates:
            out.setdefault(t.level, []).append(t)
        return out

    def to_dict(self) -> dict:
        return {
            "total_entries": self.total_entries, "severity_counts": self.severity_counts,
            "method": self.method, "templates": [t.to_dict() for t in self.templates],
        }


def _cluster_with_drain3(masked: list[str]) -> Optional[list[str]]:
    """Return one final template string per message using Drain3, or None on failure."""
    try:
        cfg = TemplateMinerConfig()
        cfg.profiling_enabled = False
        miner = TemplateMiner(config=cfg)
        cluster_ids = [miner.add_log_message(m)["cluster_id"] for m in masked]
        final = {c.cluster_id: c.get_template() for c in miner.drain.clusters}
        return [final[cid] for cid in cluster_ids]
    except Exception:
        return None


def mine_templates(log_entries: list[LogEntry]) -> TemplateSummary:
    """Group similar messages into templates and count them.

    Uses Drain3 when installed (messages are pre-masked with the regex rules, then
    Drain3 merges the remaining variants); otherwise uses the regex masks alone.
    """
    entries = list(log_entries)
    masked = [normalize_message(e.message) for e in entries]

    patterns, method = None, "regex"
    if _HAS_DRAIN3 and entries:
        patterns = _cluster_with_drain3(masked)
        if patterns is not None:
            method = "drain3"
    if patterns is None:
        patterns = masked

    groups: dict[str, list[int]] = {}
    for i, p in enumerate(patterns):
        groups.setdefault(p, []).append(i)

    templates: list[Template] = []
    for pattern, idxs in groups.items():
        lv = Counter(entries[i].level for i in idxs)
        worst = max(lv, key=lambda k: _LEVEL_WEIGHT.get(k, 0))
        times = [entries[i].ts for i in idxs]
        templates.append(Template(
            "", pattern, len(idxs), worst, dict(lv), min(times), max(times),
            entries[idxs[0]].message, idxs,
        ))
    templates.sort(key=lambda t: (-_LEVEL_WEIGHT.get(t.level, 0), -t.count, t.first_seen))
    for rank, t in enumerate(templates, start=1):
        t.template_id = f"T{rank}"
    return TemplateSummary(len(entries), severity_counts(entries), method, templates)


def dominant_error_templates(summary: TemplateSummary, top_n: int = 5, min_count: int = 2) -> list[Template]:
    """The most frequent ERROR templates (ignores one-off errors by default)."""
    errs = [t for t in summary.error_templates() if t.level_counts.get("ERROR", 0) >= min_count]
    errs.sort(key=lambda t: -t.level_counts.get("ERROR", 0))
    return errs[:top_n]


# --------------------------------------------------------------------------
# 3. Incident onset
# --------------------------------------------------------------------------
@dataclass
class OnsetEstimate:
    ts: Optional[datetime]
    method: str       # "error_burst" | "first_error" | "none"
    reason: str       # human-readable explanation (shown in the UI)
    errors_considered: int = 0

    def to_dict(self) -> dict:
        return {"ts": self.ts.isoformat() if self.ts else None, "method": self.method,
                "reason": self.reason, "errors_considered": self.errors_considered}


def estimate_onset(
    log_entries: list[LogEntry],
    templates: TemplateSummary,
    window_seconds: int = 300,
    min_burst: int = 5,
) -> OnsetEstimate:
    """Explainable onset estimate.

    Rule: take ERROR entries belonging to the dominant error templates. The onset is
    the first such error that starts a burst, i.e. at least `min_burst` dominant errors
    within `window_seconds` starting at that error. Isolated earlier errors are ignored.
    Falls back to the first ERROR entry. This is an estimate, not a certainty.
    """
    dom = dominant_error_templates(templates)
    idxs = {i for t in dom for i in t.entry_indices if log_entries[i].level == "ERROR"}
    times = sorted(log_entries[i].ts for i in idxs)

    if times:
        need = min(min_burst, len(times))
        for i, t in enumerate(times):
            j = bisect_right(times, t + timedelta(seconds=window_seconds))
            if j - i >= need:
                return OnsetEstimate(
                    t, "error_burst",
                    f"First of {need}+ dominant-pattern errors within {window_seconds}s "
                    f"({len(times)} dominant errors in total). Heuristic estimate.",
                    len(times),
                )
    errs = sorted(e.ts for e in log_entries if e.level == "ERROR")
    if errs:
        return OnsetEstimate(errs[0], "first_error",
                             "No sustained error burst found; using the first ERROR entry.", len(errs))
    return OnsetEstimate(None, "none", "No ERROR entries found, onset cannot be estimated.", 0)


def find_incident_onset(log_entries: list[LogEntry], templates: TemplateSummary) -> Optional[datetime]:
    """Interface function: the estimated onset timestamp (UTC) or None."""
    return estimate_onset(log_entries, templates).ts


# --------------------------------------------------------------------------
# 4. One-call summary for the UI / pipeline (JSON-compatible)
# --------------------------------------------------------------------------
def _frame_to_dict(frame: object) -> dict:
    if hasattr(frame, "to_dict"):
        return frame.to_dict()
    if hasattr(frame, "model_dump"):
        return frame.model_dump()
    return dict(frame)  # pragma: no cover


def summarize_logs(raw_log_text: str, top_templates: int = 10) -> dict:
    """Everything the Log Analysis panel needs, as a JSON-compatible dict."""
    entries, malformed = parse_logs_with_report(raw_log_text)
    summary = mine_templates(entries)
    onset = estimate_onset(entries, summary)
    frame = find_failing_frame(entries)
    top_frames = find_top_failing_frames(entries, top_n=3)

    # a representative stack trace: the first ERROR entry that carries one
    sample = next((e for e in entries if e.level == "ERROR" and e.trace), None)
    frames = parse_stacktrace(sample.trace) if sample else []

    return {
        "total_entries": len(entries),
        "severity_counts": summary.severity_counts,
        "malformed_lines": [m.__dict__ for m in malformed],
        "template_method": summary.method,
        "templates": [t.to_dict() for t in summary.templates[:top_templates]],
        "templates_by_level": {
            lvl: [t.to_dict() for t in ts[:top_templates]] for lvl, ts in summary.by_level().items()
        },
        "dominant_error_templates": [t.to_dict() for t in dominant_error_templates(summary)],
        "onset": onset.to_dict(),
        "failing_frame": _frame_to_dict(frame) if frame else None,
        "top_failing_frames": [{**_frame_to_dict(fr), "count": cnt} for fr, cnt in top_frames],
        "sample_stack_trace": {
            "all_frames": [_frame_to_dict(f) for f in frames],
            "application_frames": [_frame_to_dict(f) for f in application_frames(frames)],
        },
        "note": "Log frequency describes what happened; it does not by itself prove the root cause.",
    }


