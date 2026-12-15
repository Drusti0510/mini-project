"""Member 2 - Stage 3: correlate stack-trace locations with recent code changes.

Owner: Member 2. Supplies EVIDENCE only; the final root-cause decision is Member 3's.
Input : commits (list[Commit] or JSON path), frames (list[Frame]) from Member 1, onset (datetime, UTC)
Output: list[CommitScore], ranked best-first, with every score component visible.
"""
from __future__ import annotations

import json
import math
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

from .models import Commit, Frame, parse_ts

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,\d+)? @@")
CLEANUP_TERMS = ("close(", "release", "finally", "dispose", "rollback(",
                 "shutdown", "__exit__", "cleanup", "free(")
LINE_TOLERANCE = 5      # a frame within +/-5 lines of an edit counts as "touching" it
WINDOW_HOURS = 72       # deploys older than this get zero time proximity
LATE_DEPLOY_PENALTY = 0.2  # score multiplier if deployed AFTER onset

# Weights from the project spec: 0.30 / 0.20 / 0.25 / 0.25
W_FILE, W_LINE, W_TIME, W_CLEANUP = 0.30, 0.20, 0.25, 0.25


# ---------------------------------------------------------------- loading
def load_commits(source: Union[str, Path, list], service: str = "") -> list[Commit]:
    """Load commits from a JSON file path or a list of dicts. Never guesses missing data:
    a missing patch -> "" and a missing deployed_at -> None (flagged later as a gap)."""
    rows = source if isinstance(source, list) else json.loads(Path(source).read_text())
    out: list[Commit] = []
    for i, c in enumerate(rows):
        for key in ("sha", "message", "files", "committed_at"):
            if key not in c:
                raise ValueError(f"commit #{i} is missing required field '{key}'")
        if service and c.get("service", "") != service:
            continue
        out.append(Commit(
            sha=c["sha"], author=c.get("author", "unknown"), message=c["message"],
            files=list(c["files"]), patch=c.get("patch") or "",
            committed_at=parse_ts(c["committed_at"]),
            deployed_at=parse_ts(c["deployed_at"]) if c.get("deployed_at") else None,
            service=c.get("service", "")))
    return out


def commits_from_git(repo: str, since: str, deploys: Optional[dict] = None,
                     service: str = "") -> list[Commit]:
    """Optional: read real history with the git CLI. `deploys` maps sha-prefix -> ISO deploy time."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", repo, *args], capture_output=True,
                              text=True, check=True).stdout
    fmt = "%H%x1f%an%x1f%aI%x1f%s"
    commits = []
    for row in filter(None, git("log", f"--since={since}", f"--pretty=format:{fmt}").split("\n")):
        sha, author, when, msg = row.split("\x1f")
        patch = git("show", "--format=", "--unified=3", sha)
        files = re.findall(r"^\+\+\+ b/(.+)$", patch, flags=re.M)
        dep = next((parse_ts(t) for p, t in (deploys or {}).items() if sha.startswith(p)), None)
        commits.append(Commit(sha, author, msg, files, patch, parse_ts(when), dep, service))
    return commits


# ---------------------------------------------------------------- patch parsing
def parse_patch(patch: str) -> dict:
    """-> {file: {"touched": {new-file line numbers}, "removed": [...], "added": [...]}}"""
    files: dict = {}
    cur, new_ln = None, 0
    for line in patch.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            path = path[2:] if path.startswith("b/") else path
            cur = files.setdefault(path, {"touched": set(), "removed": [], "added": []})
        elif line.startswith(("--- a/", "--- /dev/null", "diff ", "index ", "\\")):
            continue
        elif (m := HUNK.match(line)):
            new_ln = int(m["start"])
        elif cur is None:
            continue
        elif line.startswith("+"):
            cur["touched"].add(new_ln)
            cur["added"].append(line[1:])
            new_ln += 1
        elif line.startswith("-"):
            cur["touched"].add(new_ln)
            cur["removed"].append(line[1:])
        else:
            new_ln += 1
    return files


def path_match(frame_file: str, commit_file: str) -> bool:
    a = re.sub(r"^(\./)+", "", frame_file.replace("\\", "/"))
    b = commit_file.replace("\\", "/")
    if "/" not in a:  # Java frames only carry the basename
        return b.rsplit("/", 1)[-1] == a
    a, b = "/" + a.lstrip("/"), "/" + b.lstrip("/")   # compare whole path segments only
    return b.endswith(a) or a.endswith(b)


# ---------------------------------------------------------------- scoring
@dataclass
class CommitScore:
    commit: Commit
    score: float
    file_overlap: float          # 0..1  (1/(1+rank) of best matching frame)
    line_overlap: float          # 0 or 1
    time_proximity: float        # 0..1
    cleanup_signal: float        # 0, 0.5 or 1
    location: Optional[tuple]    # (file, line) of best frame match
    removes_cleanup: bool
    minutes_before_onset: Optional[float]   # None if unknown; negative = deployed AFTER onset
    deployed_before_onset: Optional[bool]   # None if deploy time or onset unknown
    removed_text: str
    reasons: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)   # explicit gaps, never silently dropped

    @property
    def line_hit(self) -> bool:      # name kept for Member 3 / ranker.py compatibility
        return bool(self.line_overlap)

    def breakdown(self) -> dict:
        """Component view for the Code Changes UI panel and for debugging."""
        patch_lines = self.commit.patch.splitlines() if self.commit.patch else []
        patch_preview = "\n".join(patch_lines[:40]) if patch_lines else None
        return {
            "sha": self.commit.sha, "score": self.score,
            "author": self.commit.author,
            "message": self.commit.message,
            "files": list(self.commit.files),
            "committed_at": self.commit.committed_at.isoformat(),
            "deployed_at": self.commit.deployed_at.isoformat() if self.commit.deployed_at else None,
            "patch_preview": patch_preview,
            "file_overlap": round(self.file_overlap, 3),
            "line_overlap": self.line_overlap,
            "time_proximity": round(self.time_proximity, 3),
            "cleanup_signal": self.cleanup_signal,
            "weighted": {
                "file": round(W_FILE * self.file_overlap, 3),
                "line": round(W_LINE * self.line_overlap, 3),
                "time": round(W_TIME * self.time_proximity, 3),
                "cleanup": round(W_CLEANUP * self.cleanup_signal, 3)},
            "matched_location": self.location,
            "deployed_before_onset": self.deployed_before_onset,
            "minutes_before_onset": self.minutes_before_onset,
            "removes_cleanup": self.removes_cleanup,
            "reasons": self.reasons, "missing": self.missing}


def score_commits(commits: list[Commit], frames: list[Frame], onset: Optional[datetime],
                  window_h: float = WINDOW_HOURS) -> list[CommitScore]:
    """score = 0.30*file + 0.20*line + 0.25*time + 0.25*cleanup; x0.2 if deployed after onset."""
    out: list[CommitScore] = []
    for c in commits:
        parsed = parse_patch(c.patch) if c.patch else {}
        reasons: list[str] = []
        missing: list[str] = []

        # file overlap: innermost application frame has weight 1.0, next 0.5, ...
        file_w, hit = 0.0, None
        for rank, fr in enumerate(frames):
            w = 1 / (1 + rank)
            for f in c.files:
                if path_match(fr.file, f) and w > file_w:
                    file_w, hit = w, (f, fr.line)

        # line overlap: any stack-frame line within tolerance of an edited line
        line_hit = 0.0
        for fr in frames:
            info = next((v for k, v in parsed.items() if path_match(fr.file, k)), None)
            if info and any(abs(fr.line - t) <= LINE_TOLERANCE for t in info["touched"]):
                line_hit = 1.0
                break

        # removed-cleanup signal (a signal to investigate, not proof)
        removed = "\n".join(l for v in parsed.values() for l in v["removed"]).lower()
        risky = any(t in removed for t in CLEANUP_TERMS)
        cleanup = 1.0 if (risky and file_w) else 0.5 if risky else 0.0

        # time proximity + deployment ordering (commit time alone does not prove deployment)
        minutes: Optional[float] = None
        before: Optional[bool] = None
        if c.deployed_at is None or onset is None:
            time_s = 0.3
            before = None
            missing.append("deploy time or error onset unknown; timing evidence is weak")
        else:
            hours = (onset - c.deployed_at).total_seconds() / 3600
            minutes = hours * 60
            before = hours >= 0
            time_s = math.exp(-hours / 12) if 0 <= hours <= window_h else 0.0
            if hours < 0:
                reasons.append("deployed AFTER errors began; cannot be the trigger")
        if not c.patch:
            missing.append("patch/diff missing; line overlap and cleanup signal unknown")

        score = W_FILE * file_w + W_LINE * line_hit + W_TIME * time_s + W_CLEANUP * cleanup
        if before is False:
            score *= LATE_DEPLOY_PENALTY
        out.append(CommitScore(c, round(score, 3), file_w, line_hit, time_s, cleanup, hit,
                               risky, minutes, before, removed, reasons, missing))
    return sorted(out, key=lambda s: -s.score)


def top_suspects(scores: list[CommitScore], n: int = 3, min_score: float = 0.0) -> list[dict]:
    """Short, JSON-friendly evidence summaries for the pipeline / UI."""
    res = []
    for s in scores[:n]:
        if s.score < min_score:
            continue
        loc = f"{s.location[0]}:{s.location[1]}" if s.location else "no frame match"
        res.append({**s.breakdown(),
                    "summary": f'{s.commit.sha[:7]} "{s.commit.message}" - {loc}; '
                               f'score {s.score:.2f}'
                               + ("; removes cleanup code" if s.removes_cleanup else "")})
    return res
