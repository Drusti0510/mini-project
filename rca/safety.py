"""Safety policy gating recovery actions (Member 4).

Read-only verification actions are allowed immediately. Mutating actions are
gated behind confidence, timing, dry-run review, human approval, and cooldowns.
High-risk actions are always blocked from automated execution.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Union


@dataclass(frozen=True)
class ActionSpec:
    key: str
    description: str
    risk: str = "low"                 # "low" | "medium" | "high"
    mutating: bool = False
    min_confidence: float = 0.0
    require_deployment_verified: bool = False
    require_before_onset: bool = False
    cooldown_seconds: int = 300


@dataclass
class GateContext:
    deployment_verified: bool = False
    dry_run_reviewed: bool = False
    approver: Optional[str] = None


@dataclass
class ActionDecision:
    key: str
    description: str
    risk: str
    mutating: bool
    status: str                       # "allowed" | "needs_approval" | "blocked"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "description": self.description,
            "risk": self.risk,
            "mutating": self.mutating,
            "status": self.status,
            "reasons": list(self.reasons),
        }


ACTIONS: dict[str, ActionSpec] = {
    "verify_deployment": ActionSpec(
        key="verify_deployment",
        description="Confirm the suspect build is what is running and it was deployed before the errors began",
        risk="low",
        mutating=False,
    ),
    "check_pool_metrics": ActionSpec(
        key="check_pool_metrics",
        description="Plot pool utilisation: a steady climb after the deploy suggests a leak, a spike suggests load",
        risk="low",
        mutating=False,
    ),
    "rollback_deployment": ActionSpec(
        key="rollback_deployment",
        description="Roll the service back to the previous revision (reversible)",
        risk="medium",
        mutating=True,
        min_confidence=0.60,
        require_deployment_verified=True,
        require_before_onset=True,
    ),
    "restart_service": ActionSpec(
        key="restart_service",
        description="Restart pods to free leaked connections (temporary relief, the bug stays)",
        risk="medium",
        mutating=True,
        min_confidence=0.40,
    ),
    "rollback_db_migration": ActionSpec(
        key="rollback_db_migration",
        description="Revert database schema migration (irreversible risk to data)",
        risk="high",
        mutating=True,
        min_confidence=0.90,
    ),
}


class SafetyGate:
    """Evaluates recovery actions against policy gates and records an audit log."""

    def __init__(self, audit_path: Optional[Union[str, Path]] = None) -> None:
        self.audit_path = Path(audit_path) if audit_path else None
        self._last_executed: dict[tuple[str, str], datetime] = {}

    def evaluate(
        self,
        action: ActionSpec,
        confidence: float,
        deployed_before_onset: Optional[bool],
        service: str,
        ctx: Optional[GateContext] = None,
    ) -> ActionDecision:
        ctx = ctx or GateContext()
        if not action.mutating:
            return ActionDecision(
                key=action.key,
                description=action.description,
                risk=action.risk,
                mutating=action.mutating,
                status="allowed",
                reasons=[],
            )

        blockers: list[str] = []
        approvals: list[str] = []

        if action.risk == "high":
            blockers.append("high_risk: high-risk actions cannot be executed automatically")

        last = self._last_executed.get((service, action.key))
        if last is not None:
            elapsed = (datetime.now(timezone.utc) - last).total_seconds()
            if elapsed < action.cooldown_seconds:
                remaining = int(action.cooldown_seconds - elapsed)
                blockers.append(f"cooldown: wait {remaining}s before repeating {action.key} on {service}")

        if action.require_deployment_verified and not ctx.deployment_verified:
            blockers.append("deployment_verified: verify the running build and deploy time first")

        if action.require_before_onset and deployed_before_onset is not True:
            blockers.append("suspect_before_onset: the suspect change must have shipped before the errors began")

        if confidence < action.min_confidence:
            blockers.append(f"confidence: needs >= {action.min_confidence:.2f}, have {confidence:.2f}")

        if not ctx.dry_run_reviewed:
            approvals.append("dry_run_reviewed: review the dry-run output before touching prod")

        if not (ctx.approver and str(ctx.approver).strip()):
            approvals.append("human_approval: a named human must approve")

        if blockers:
            status = "blocked"
            reasons = blockers + approvals
        elif approvals:
            status = "needs_approval"
            reasons = approvals
        else:
            status = "allowed"
            reasons = []

        return ActionDecision(
            key=action.key,
            description=action.description,
            risk=action.risk,
            mutating=action.mutating,
            status=status,
            reasons=reasons,
        )

    def execute(
        self,
        decision: ActionDecision,
        service: str,
        ctx: Optional[GateContext] = None,
        runner: Optional[Callable[[str], str]] = None,
    ) -> str:
        ctx = ctx or GateContext()
        if decision.status != "allowed":
            raise PermissionError(
                f"Action '{decision.key}' is {decision.status}: {'; '.join(decision.reasons)}"
            )

        output = runner(decision.key) if runner else f"executed {decision.key} on {service}"
        now = datetime.now(timezone.utc)
        self._last_executed[(service, decision.key)] = now

        if self.audit_path is not None:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": now.isoformat(),
                "service": service,
                "action": decision.key,
                "approver": ctx.approver,
                "status": "executed",
                "output": output,
            }
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

        return output
