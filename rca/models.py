"""Shared data contract for the whole team.

Change only by team agreement (open a PR and tell everyone).
All timestamps are timezone-aware UTC.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal, Optional, Union

Level = Literal["DEBUG", "INFO", "WARN", "ERROR"]


def parse_ts(raw: Union[str, datetime]) -> datetime:
    """Parse an ISO-8601 timestamp string (or datetime) into timezone-aware UTC."""
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw.astimezone(timezone.utc)
    s = raw.strip().replace(",", ".").replace(" ", "T", 1)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# ---------- Member 1: logs and stack traces ----------
@dataclass
class LogEntry:
    ts: datetime                      # UTC
    level: Level
    service: str = "unknown"
    message: str = ""
    trace: Optional[str] = None


@dataclass
class Frame:
    file: str
    line: int = 0                     # 0 if unknown
    func: str = ""                    # frames are innermost first

    def to_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "func": self.func}


@dataclass
class Template:
    id: str                           # e.g. "T1"
    pattern: str                      # "<*>" marks variable parts
    count: int
    level: Level = "ERROR"


@dataclass
class TemplateSummary:
    templates: list[Template] = field(default_factory=list)


@dataclass
class OnsetEstimate:
    timestamp: Optional[datetime] = None
    method: str = ""                  # e.g. "error_burst"
    reason: str = ""                  # human-readable explanation


# ---------- Member 2: code changes and history ----------
@dataclass
class Commit:
    sha: str
    author: str = "unknown"
    message: str = ""
    files: list[str] = field(default_factory=list)
    patch: str = ""
    committed_at: Optional[datetime] = None
    deployed_at: Optional[datetime] = None
    service: str = ""


@dataclass
class Incident:
    id: str
    title: str
    symptoms: str
    root_cause: str
    category: str
    fix: str = ""


@dataclass
class Change:
    commit: str
    author: str = "unknown"
    ts: Optional[datetime] = None
    message: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class HistoricalIncident:
    id: str
    title: str
    root_cause: str
    resolution: str = ""
    occurred_at: Optional[datetime] = None


# ---------- Member 3: ranking ----------
@dataclass
class Evidence:
    id: str
    kind: str
    summary: str
    weight: float
    ref: str = ""


@dataclass
class Hypothesis:
    category: str = ""
    title: str = ""
    confidence: float = 0.0           # heuristic score, NOT a probability
    evidence: list[str] = field(default_factory=list)
    missing_info: list[str] = field(default_factory=list)
    verify_questions: list[str] = field(default_factory=list)
    action_keys: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be in [0.0, 1.0], got {self.confidence}")


# ---------- Member 4: safety and integration ----------
@dataclass
class RecoveryAction:
    name: str                         # e.g. "rollback", "restart"
    description: str = ""


@dataclass
class SafetyDecision:
    action: RecoveryAction
    allowed: bool
    requires_human_approval: bool = True
    reason: str = ""


@dataclass
class InvestigationRequest:
    logs: str
    changes: Optional[str] = None
    history: Optional[str] = None


@dataclass
class InvestigationResult:
    onset: Optional[OnsetEstimate] = None
    hypotheses: list[Hypothesis] = field(default_factory=list)
    missing_info: list[str] = field(default_factory=list)
    safety: list[SafetyDecision] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
