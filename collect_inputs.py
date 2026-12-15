"""Collect real inputs for AIRCAS from git, a deploy-times file, and past-incident CSV/notes.

Usage:
    python collect_inputs.py --repo /path/to/repo --deploys deploys.json --incidents-source notes/ --out-dir gathered/
    python collect_inputs.py --repo . --out-dir gathered/ --force
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rca.changes import commits_from_git
from rca.history import REQUIRED as INCIDENT_REQUIRED
from rca.models import Commit, Incident, parse_ts


@dataclass
class CollectionReport:
    commits: list[Commit] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    deploys_loaded: int = 0
    missing: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    written_files: list[str] = field(default_factory=list)


def load_deploy_times(path: Path) -> tuple[dict[str, str], list[str]]:
    """Load sha -> ISO deploy timestamp from a JSON or CSV file. Never guesses missing times."""
    warnings: list[str] = []
    deploys: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Deploy times file not found: {p}")

    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            items = list(data.items())
        elif isinstance(data, list):
            items = [
                (row.get("sha") or row.get("commit") or "", row.get("deployed_at") or row.get("ts") or "")
                for row in data if isinstance(row, dict)
            ]
        else:
            raise ValueError("Deploy JSON must be a {sha: timestamp} dict or list of objects.")

        for sha, ts in items:
            sha_s = str(sha).strip()
            ts_s = str(ts).strip()
            if not sha_s or not ts_s:
                warnings.append(f"Skipped incomplete deploy entry: sha={sha!r}")
                continue
            try:
                parse_ts(ts_s)
            except ValueError:
                warnings.append(f"Skipped invalid deploy timestamp for {sha_s}: {ts_s!r}")
                continue
            deploys[sha_s] = ts_s
        return deploys, warnings

    with p.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader, start=2):
            lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            sha_s = lower.get("sha") or lower.get("commit") or ""
            ts_s = lower.get("deployed_at") or lower.get("timestamp") or lower.get("ts") or ""
            if not sha_s or not ts_s:
                warnings.append(f"Deploy CSV row {idx}: missing sha or deployed_at")
                continue
            try:
                parse_ts(ts_s)
            except ValueError:
                warnings.append(f"Deploy CSV row {idx}: invalid timestamp {ts_s!r}")
                continue
            deploys[sha_s] = ts_s
    return deploys, warnings


def _parse_note_file(path: Path) -> tuple[Optional[Incident], Optional[str]]:
    """Parse a markdown/text incident note using key: value lines or ## Heading sections."""
    text = path.read_text(encoding="utf-8")
    fields: dict[str, str] = {}

    # 1) Heading sections (# Title, ## Symptoms, ## Root Cause, ...)
    current_key: Optional[str] = None
    buf: list[str] = []
    for line in text.splitlines():
        m_kv = re.match(r"^(id|title|symptoms|root_cause|root cause|category|fix)\s*:\s*(.+)$", line.strip(), re.I)
        m_h = re.match(r"^#{1,3}\s+(.+?)\s*$", line.strip())
        if m_kv:
            if current_key and buf:
                fields.setdefault(current_key, " ".join(buf).strip())
                buf = []
            key = m_kv.group(1).lower().replace(" ", "_")
            fields[key] = m_kv.group(2).strip()
            current_key = None
        elif m_h:
            if current_key and buf:
                fields.setdefault(current_key, " ".join(buf).strip())
                buf = []
            heading = m_h.group(1).lower().replace(" ", "_")
            if heading in ("symptoms", "root_cause", "category", "fix", "id"):
                current_key = heading
            elif "title" not in fields:
                fields["title"] = m_h.group(1).strip()
                current_key = None
            else:
                current_key = None
        elif current_key:
            if line.strip():
                buf.append(line.strip())
    if current_key and buf:
        fields.setdefault(current_key, " ".join(buf).strip())

    fields.setdefault("id", path.stem)
    missing = [k for k in INCIDENT_REQUIRED if not fields.get(k, "").strip()]
    if missing:
        return None, f"{path.name}: missing required field(s): {', '.join(missing)}"
    return Incident(**{k: fields[k].strip() for k in INCIDENT_REQUIRED}), None


def load_incidents_from_source(source: Path) -> tuple[list[Incident], list[str]]:
    """Load past incidents from a CSV file, JSON file, or folder of .md/.txt notes."""
    p = Path(source)
    if not p.exists():
        raise FileNotFoundError(f"Incidents source not found: {p}")

    incidents: list[Incident] = []
    warnings: list[str] = []

    if p.is_dir():
        note_files = sorted(f for f in p.iterdir() if f.is_file() and f.suffix.lower() in (".md", ".txt"))
        if not note_files:
            warnings.append(f"No .md or .txt note files found in {p}")
        for note in note_files:
            inc, err = _parse_note_file(note)
            if err:
                warnings.append(err)
            elif inc is not None:
                incidents.append(inc)
        return incidents, warnings

    if p.suffix.lower() == ".csv":
        with p.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader, start=2):
                lower = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
                miss = [k for k in INCIDENT_REQUIRED if not lower.get(k)]
                if miss:
                    warnings.append(f"Incidents CSV row {idx}: missing field(s) {', '.join(miss)}")
                    continue
                incidents.append(Incident(**{k: lower[k] for k in INCIDENT_REQUIRED}))
        return incidents, warnings

    if p.suffix.lower() == ".json":
        rows = json.loads(p.read_text(encoding="utf-8"))
        for idx, row in enumerate(rows):
            miss = [k for k in INCIDENT_REQUIRED if not str(row.get(k, "")).strip()]
            if miss:
                warnings.append(f"Incidents JSON #{idx}: missing field(s) {', '.join(miss)}")
                continue
            incidents.append(Incident(**{k: str(row[k]).strip() for k in INCIDENT_REQUIRED}))
        return incidents, warnings

    raise ValueError(f"Unsupported incidents source format: {p}")


def _commit_to_dict(c: Commit) -> dict:
    return {
        "sha": c.sha,
        "author": c.author,
        "service": c.service,
        "message": c.message,
        "files": list(c.files),
        "patch": c.patch,
        "committed_at": c.committed_at.isoformat() if c.committed_at else None,
        "deployed_at": c.deployed_at.isoformat() if c.deployed_at else None,
    }


def _incident_to_dict(inc: Incident) -> dict:
    return {k: getattr(inc, k) for k in INCIDENT_REQUIRED}


def collect_inputs(
    repo: Optional[Path] = None,
    since: str = "24 hours ago",
    service: str = "",
    deploys_file: Optional[Path] = None,
    incidents_source: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    force: bool = False,
) -> CollectionReport:
    """Gather commits, deploy times, and past incidents; check gaps; write outputs safely."""
    report = CollectionReport()
    deploy_map: dict[str, str] = {}

    if deploys_file is not None:
        deploy_map, dep_warn = load_deploy_times(Path(deploys_file))
        report.deploys_loaded = len(deploy_map)
        report.warnings.extend(dep_warn)
    else:
        report.missing.append("No deploy-times file provided (commit deploy times will be unknown).")

    if repo is not None:
        report.commits = commits_from_git(str(repo), since=since, deploys=deploy_map, service=service)
        if not report.commits:
            report.missing.append(f"No git commits found in {repo} since '{since}'.")
        else:
            no_deploy = sum(1 for c in report.commits if c.deployed_at is None)
            if no_deploy:
                report.missing.append(f"{no_deploy} of {len(report.commits)} commit(s) have no deploy time.")
            no_patch = sum(1 for c in report.commits if not c.patch)
            if no_patch:
                report.missing.append(f"{no_patch} of {len(report.commits)} commit(s) have no diff/patch.")
    else:
        report.missing.append("No git repository provided (code changes not collected).")

    if incidents_source is not None:
        incs, inc_warn = load_incidents_from_source(Path(incidents_source))
        report.incidents = incs
        report.warnings.extend(inc_warn)
        if not incs:
            report.missing.append(f"No valid past incidents loaded from {incidents_source}.")
    else:
        report.missing.append("No past incidents CSV or notes folder provided.")

    if out_dir is not None:
        dest = Path(out_dir)
        dest.mkdir(parents=True, exist_ok=True)
        commits_path = dest / "commits.json"
        incidents_path = dest / "incidents.json"

        targets: list[tuple[Path, list[dict]]] = []
        if repo is not None:
            targets.append((commits_path, [_commit_to_dict(c) for c in report.commits]))
        if incidents_source is not None:
            targets.append((incidents_path, [_incident_to_dict(i) for i in report.incidents]))

        existing = [p for p, _ in targets if p.exists()]
        if existing and not force:
            names = ", ".join(str(p) for p in existing)
            raise FileExistsError(f"Refusing to overwrite existing file(s) without --force: {names}")

        for p, payload in targets:
            p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            report.written_files.append(str(p))

    return report


def format_summary(report: CollectionReport) -> str:
    lines = [
        "AIRCAS Input Collection Summary",
        "-------------------------------",
        f"Commits collected : {len(report.commits)}",
        f"Deploy times read : {report.deploys_loaded}",
        f"Past incidents    : {len(report.incidents)}",
    ]
    if report.written_files:
        lines.append("Files written     : " + ", ".join(report.written_files))
    if report.missing:
        lines.append("\nMissing / Incomplete:")
        for m in report.missing:
            lines.append(f"  - {m}")
    if report.warnings:
        lines.append("\nWarnings:")
        for w in report.warnings:
            lines.append(f"  - {w}")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Collect git commits, deploy times, and past incidents for AIRCAS.")
    p.add_argument("--repo", type=Path, help="Path to local git repository")
    p.add_argument("--since", default="24 hours ago", help="Git log time window (default: '24 hours ago')")
    p.add_argument("--service", default="", help="Service name to tag collected commits")
    p.add_argument("--deploys", type=Path, help="JSON or CSV file mapping commit sha -> deployed_at")
    p.add_argument("--incidents-source", type=Path, help="CSV, JSON, or folder of .md/.txt incident notes")
    p.add_argument("--out-dir", type=Path, help="Directory to write commits.json and incidents.json")
    p.add_argument("--force", action="store_true", help="Overwrite existing output files")
    args = p.parse_args(argv)

    try:
        report = collect_inputs(
            repo=args.repo,
            since=args.since,
            service=args.service,
            deploys_file=args.deploys,
            incidents_source=args.incidents_source,
            out_dir=args.out_dir,
            force=args.force,
        )
    except (FileExistsError, FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(format_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
