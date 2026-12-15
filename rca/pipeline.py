"""End-to-end investigation pipeline wiring Members 1, 2, 3 and 4."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import llm, ranker
from .changes import commits_from_git, load_commits, score_commits, top_suspects
from .history import build_query, load_incidents, retrieve_similar_incidents
from .ingest import ingest_logs
from .loaders import load_json_source, load_text
from .logs import (
    dominant_error_templates,
    estimate_onset,
    mine_templates,
    parse_logs_with_report,
    summarize_logs,
)
from .models import parse_ts
from .safety import ACTIONS, ActionDecision, ActionSpec, GateContext, SafetyGate
from .stacktrace import (
    application_frames,
    find_top_failing_frames,
    parse_exception,
    parse_stacktrace,
)


def _infer_service(entries: list, explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    services = [e.service for e in entries if e.service and e.service != "unknown"]
    if not services:
        return "unknown"
    return Counter(services).most_common(1)[0][0]


def _parse_user_dt(raw: Optional[str], tz_name: str = "UTC") -> Optional[datetime]:
    """Parse an optional timestamp string in the given IANA timezone and convert to UTC."""
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    dt = parse_ts(s) if (s.endswith(("Z", "z")) or "+" in s[10:] or "-" in s[10:]) else datetime.fromisoformat(s.replace(" ", "T", 1))
    if dt.tzinfo is None:
        try:
            tz = ZoneInfo(tz_name or "UTC")
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown timezone '{tz_name}'") from exc
        dt = dt.replace(tzinfo=tz)
    return dt.astimezone(timezone.utc)


def _build_timeline(
    entries: list,
    onset_dt: Optional[datetime],
    deployed_dt: Optional[datetime],
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
    max_buckets: int = 16,
) -> dict:
    """Bucket parsed log entries chronologically for timeline visualization."""
    if not entries:
        return {
            "buckets": [],
            "onset": onset_dt.isoformat() if onset_dt else None,
            "deployed_at": deployed_dt.isoformat() if deployed_dt else None,
            "incident_start": start_dt.isoformat() if start_dt else None,
            "incident_end": end_dt.isoformat() if end_dt else None,
        }

    times = [e.ts for e in entries]
    min_ts, max_ts = min(times), max(times)
    span_sec = (max_ts - min_ts).total_seconds()

    if span_sec <= 0:
        counts = Counter(e.level for e in entries)
        buckets = [{
            "label": min_ts.strftime("%H:%M:%S"),
            "start": min_ts.isoformat(),
            "end": max_ts.isoformat(),
            "error": counts.get("ERROR", 0),
            "warn": counts.get("WARN", 0),
            "info": sum(v for k, v in counts.items() if k not in ("ERROR", "WARN")),
            "total": len(entries),
        }]
    else:
        n_buckets = min(max_buckets, max(6, len(entries)))
        step_sec = span_sec / n_buckets
        time_fmt = "%m-%d %H:%M" if span_sec > 86400 else ("%H:%M" if span_sec >= 120 else "%H:%M:%S")
        buckets = []
        for idx in range(n_buckets):
            b_start = min_ts + timedelta(seconds=idx * step_sec)
            b_end = min_ts + timedelta(seconds=(idx + 1) * step_sec)
            buckets.append({
                "label": b_start.strftime(time_fmt),
                "start": b_start.isoformat(),
                "end": b_end.isoformat(),
                "error": 0,
                "warn": 0,
                "info": 0,
                "total": 0,
            })
        for e in entries:
            idx = min(n_buckets - 1, int(((e.ts - min_ts).total_seconds() / span_sec) * n_buckets))
            b = buckets[idx]
            if e.level == "ERROR":
                b["error"] += 1
            elif e.level == "WARN":
                b["warn"] += 1
            else:
                b["info"] += 1
            b["total"] += 1

    return {
        "buckets": buckets,
        "onset": onset_dt.isoformat() if onset_dt else None,
        "deployed_at": deployed_dt.isoformat() if deployed_dt else None,
        "incident_start": start_dt.isoformat() if start_dt else None,
        "incident_end": end_dt.isoformat() if end_dt else None,
    }


def run_investigation(
    log_text: Union[str, Path] = "",
    incident: Optional[Union[str, Path, dict]] = None,
    commits: Optional[Union[str, Path, list]] = None,
    past_incidents: Optional[Union[str, Path, list]] = None,
    service: Optional[str] = None,
    have_metrics: bool = False,
    use_ai: bool = False,
    gate_context: Optional[GateContext] = None,
    symptoms: Optional[str] = None,
    repo_path: Optional[str] = None,
    since: str = "24 hours ago",
    use_builtin_history: bool = False,
    environment: Optional[str] = None,
    incident_start: Optional[str] = None,
    incident_end: Optional[str] = None,
    timezone_name: str = "UTC",
    release_version: Optional[str] = None,
    deployed_at: Optional[str] = None,
    metrics_summary: Optional[str] = None,
    gate: Optional[SafetyGate] = None,
) -> dict:
    """Run all 4 stages of the AIRCAS pipeline and return a JSON-compatible dict."""
    start_utc = _parse_user_dt(incident_start, timezone_name)
    end_utc = _parse_user_dt(incident_end, timezone_name)
    if start_utc and end_utc and end_utc < start_utc:
        raise ValueError("Incident end time must be after incident start time.")
    deployed_utc = _parse_user_dt(deployed_at, timezone_name)

    raw_logs = load_text(log_text) if log_text is not None else ""
    had_raw_logs = bool(raw_logs.strip())
    if not had_raw_logs and symptoms and symptoms.strip():
        ts_dt = start_utc or datetime.now(timezone.utc)
        now_iso = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        svc = (service or "unknown").strip() or "unknown"
        raw_logs = f"{now_iso} ERROR {svc}: {symptoms.strip()}"
    elif had_raw_logs and (
        "Traceback (most recent call last):" in raw_logs
        or "\tat " in raw_logs
        or "    at " in raw_logs
        or "goroutine " in raw_logs
    ):
        test_entries, _ = parse_logs_with_report(raw_logs)
        if not test_entries:
            ts_dt = start_utc or datetime.now(timezone.utc)
            now_iso = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            svc = (service or "unknown").strip() or "unknown"
            summary_line = (symptoms or "Application error").strip()
            raw_logs = f"{now_iso} ERROR {svc}: {summary_line}\n{raw_logs.strip()}"

    ingested = ingest_logs(raw_logs)
    normalized_logs = ingested.text if ingested.detected_format in ("jsonl", "json", "csv", "numeric_text", "mixed") else raw_logs

    entries, _ = parse_logs_with_report(normalized_logs)
    entries_before_filter = len(entries)
    window_warnings: list[str] = []
    if (start_utc or end_utc) and entries:
        filtered = [
            e for e in entries
            if (start_utc is None or e.ts >= start_utc) and (end_utc is None or e.ts <= end_utc)
        ]
        if filtered:
            entries = filtered
            normalized_logs = "\n".join(
                f"{e.ts.strftime('%Y-%m-%dT%H:%M:%SZ')} {e.level} {e.service}: {e.message}"
                + (f"\n{e.trace}" if e.trace else "")
                for e in entries
            )
        else:
            window_warnings.append("No parsed log entries fell within the specified incident start/end window; analysed all parsed entries.")

    summary = mine_templates(entries)
    onset = estimate_onset(entries, summary)
    log_analysis = summarize_logs(normalized_logs)
    effective_onset_dt = onset.ts or start_utc

    # Inspect ALL error traces (not only the first one) for failing locations and commit matching.
    seen_frame_keys: set[tuple[str, int, str]] = set()
    all_frames = []
    app_frames = []
    for fr, _ in find_top_failing_frames(entries, top_n=10):
        key = (fr.file, fr.line, fr.func)
        if key not in seen_frame_keys:
            seen_frame_keys.add(key)
            all_frames.append(fr)
            app_frames.append(fr)

    for e in entries:
        if e.level != "ERROR" or not e.trace:
            continue
        parsed = parse_stacktrace(e.trace)
        for fr in parsed:
            key = (fr.file, fr.line, fr.func)
            if key not in seen_frame_keys:
                seen_frame_keys.add(key)
                all_frames.append(fr)
                if fr in application_frames([fr]):
                    app_frames.append(fr)

    frames_for_commits = app_frames or all_frames

    sample = next((e for e in entries if e.level == "ERROR" and e.trace), None)
    exc_type, exc_msg = parse_exception(sample.trace) if sample else ("", "")
    if sample:
        log_analysis["exception"] = {"type": exc_type, "message": exc_msg}

    detected_service = _infer_service(entries, service)
    resolved_env = (environment or (incident.get("environment") if isinstance(incident, dict) else None) or "unknown").strip() or "unknown"

    incident_obj = load_json_source(incident) if incident is not None else None
    incident_report = None
    if isinstance(incident_obj, dict):
        sev = ranker.classify_severity(incident_obj)
        prio = ranker.classify_priority(sev)
        incident_report = {
            "service": incident_obj.get("service", detected_service),
            "environment": resolved_env,
            "affected_users": incident_obj.get("affected_users", 0),
            "severity": sev,
            "priority": prio,
        }

    warnings: list[str] = list(window_warnings)
    if had_raw_logs and len(entries) == 0:
        warnings.append("No log lines could be parsed from the provided log input. Do not rely on this diagnosis.")

    raw_commits = load_json_source(commits) if commits is not None else None
    if raw_commits:
        commit_objs = load_commits(raw_commits, service=detected_service if service else "")
        if deployed_utc and commit_objs and commit_objs[0].deployed_at is None:
            commit_objs[0].deployed_at = deployed_utc
        commit_scores = score_commits(commit_objs, frames_for_commits, effective_onset_dt)
    elif repo_path and repo_path.strip():
        try:
            commit_objs = commits_from_git(repo_path.strip(), since=since, service=service or "")
        except Exception as exc:
            raise ValueError(f"Could not read git commits from '{repo_path}': {exc}") from exc
        if deployed_utc and commit_objs and commit_objs[0].deployed_at is None:
            commit_objs[0].deployed_at = deployed_utc
        commit_scores = score_commits(commit_objs, frames_for_commits, effective_onset_dt)
    else:
        commit_objs = []
        commit_scores = []
        warnings.append("No commits supplied: code changes not analysed.")

    raw_history = load_json_source(past_incidents) if past_incidents is not None else None
    if raw_history is None and use_builtin_history:
        default_history = Path(__file__).resolve().parent.parent / "data" / "incidents.json"
        if default_history.is_file():
            raw_history = load_json_source(default_history)
    if raw_history:
        incident_objs = load_incidents(raw_history)
        top_patterns = [t.pattern for t in dominant_error_templates(summary)]
        if symptoms and symptoms.strip():
            top_patterns.append(symptoms.strip())
        query = build_query(detected_service, exc_type, exc_msg, top_patterns)
        hits = retrieve_similar_incidents(query, incident_objs)
    else:
        hits = []
        warnings.append("No past incidents supplied: history not searched.")

    effective_have_metrics = bool(have_metrics or (metrics_summary and metrics_summary.strip()))
    all_templates = [t.to_dict() for t in summary.templates]
    missing = ranker.find_missing(
        len(entries),
        frames_for_commits,
        commit_scores,
        hits,
        effective_have_metrics,
        len(commit_objs),
    )

    onset_iso = effective_onset_dt.isoformat() if effective_onset_dt else None
    evidence, hypotheses = ranker.rank(all_templates, commit_scores, hits, missing, onset=onset_iso)

    matched_ids = set()
    for sig in ranker.SIGNATURES.values():
        for tmpl in ranker.match_templates(all_templates, sig):
            matched_ids.add(tmpl["template_id"])
    unclassified = [
        {**t, "classification": "unclassified", "confidence": None}
        for t in all_templates
        if t["level"] == "ERROR" and t["template_id"] not in matched_ids
    ]

    gate = gate or SafetyGate()
    ctx = gate_context or GateContext()

    release_context = None
    if (release_version and release_version.strip()) or deployed_utc:
        release_before_onset = (deployed_utc <= effective_onset_dt) if (deployed_utc and effective_onset_dt) else None
        release_context = {
            "version": (release_version or "").strip() or None,
            "deployed_at": deployed_utc.isoformat() if deployed_utc else None,
            "deployed_before_onset": release_before_onset,
        }
        for h in hypotheses:
            if h.get("deployed_at") is None and release_context["deployed_at"] is not None:
                h["deployed_at"] = release_context["deployed_at"]
            if h.get("deployed_before_onset") is None and release_before_onset is not None:
                h["deployed_before_onset"] = release_before_onset

    for h in hypotheses:
        if use_ai:
            h["explanation"] = llm.explain_investigation(h, evidence, missing)
        else:
            h["explanation"] = {
                "source": "Safe Template",
                "validation": "Not run - template built from supplied evidence.",
                "explanation": llm.generate_template_explanation(h, evidence),
            }

        decisions: list[dict] = []
        for key in h.get("action_keys", []):
            spec = ACTIONS.get(
                key,
                ActionSpec(key=key, description=key.replace("_", " ").capitalize(), risk="medium", mutating=True, min_confidence=0.6),
            )
            decision: ActionDecision = gate.evaluate(
                spec,
                h["confidence"],
                h.get("deployed_before_onset"),
                detected_service,
                ctx,
            )
            decisions.append(decision.to_dict())
        h["actions"] = decisions

    similar_incidents = [
        {
            "id": hit.incident.id,
            "title": hit.incident.title,
            "category": hit.incident.category,
            "similarity": round(hit.similarity, 3),
            "root_cause": hit.incident.root_cause,
            "fix": hit.incident.fix,
        }
        for hit in hits
    ]

    classification = "unclassified" if (not hypotheses and unclassified) else ("classified" if hypotheses else "none")
    top_confidence = hypotheses[0]["confidence"] if hypotheses else None
    ingest_info = ingested.to_dict()
    ingest_info["reliable"] = (len(entries) > 0) or (not had_raw_logs)
    timeline_deployed = deployed_utc or (commit_scores[0].commit.deployed_at if commit_scores else None)

    return {
        "service": detected_service,
        "environment": resolved_env,
        "classification": classification,
        "confidence": top_confidence,
        "incident_report": incident_report,
        "incident_window": {
            "start": start_utc.isoformat() if start_utc else None,
            "end": end_utc.isoformat() if end_utc else None,
            "timezone": timezone_name,
            "entries_before_filter": entries_before_filter,
            "entries_after_filter": len(entries),
        },
        "release": release_context,
        "metrics_summary": (metrics_summary or "").strip() or None,
        "ingest_report": ingest_info,
        "log_analysis": log_analysis,
        "timeline": _build_timeline(entries, effective_onset_dt, timeline_deployed, start_utc, end_utc),
        "code_changes": top_suspects(commit_scores, n=len(commit_scores)) if commit_scores else [],
        "similar_incidents": similar_incidents,
        "evidence": evidence,
        "hypotheses": hypotheses,
        "unclassified_log_templates": unclassified,
        "missing": missing,
        "warnings": warnings,
    }
