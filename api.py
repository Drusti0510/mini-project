"""FastAPI app: serves the web UI (/), auth, presets, /investigate, /actions/execute, /audit, and /health."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import Cookie, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from rca.pipeline import run_investigation
from rca.safety import ACTIONS, ActionSpec, GateContext, SafetyGate

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
UI_INDEX = ROOT / "frontend" / "index.html"

app = FastAPI(title="AIRCAS API", version="1.0.0")
_GATE = SafetyGate()
_AUDIT_HISTORY: list[dict[str, Any]] = []


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return f"{salt}${digest}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = _hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(candidate, digest)


_USERS: dict[str, dict[str, str]] = {
    "alice": {
        "username": "alice",
        "display_name": "Alice (On-Call Approver)",
        "role": "approver",
        "password_hash": _hash_password("alice123"),
    },
    "bob": {
        "username": "bob",
        "display_name": "Bob (Viewer)",
        "role": "viewer",
        "password_hash": _hash_password("bob123"),
    },
}
_SESSIONS: dict[str, dict[str, str]] = {}


def _public_user(u: dict[str, str]) -> dict[str, str]:
    return {"username": u["username"], "display_name": u["display_name"], "role": u["role"]}


def _current_user(
    authorization: Optional[str] = None,
    aircas_session: Optional[str] = None,
) -> Optional[dict[str, str]]:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif aircas_session:
        token = aircas_session
    if not token:
        return None
    return _SESSIONS.get(token)


class LoginPayload(BaseModel):
    username: str
    password: str


class SignupPayload(BaseModel):
    username: str
    password: str
    display_name: Optional[str] = None
    role: Literal["viewer", "approver"] = "viewer"


class InvestigatePayload(BaseModel):
    logs: str = ""
    symptoms: Optional[str] = None
    incident: Optional[dict[str, Any]] = None
    commits: Optional[list[dict[str, Any]]] = None
    past_incidents: Optional[list[dict[str, Any]]] = None
    repo_path: Optional[str] = None
    since: str = "24 hours ago"
    use_builtin_history: bool = False
    service: Optional[str] = None
    environment: Optional[str] = None
    incident_start: Optional[str] = None
    incident_end: Optional[str] = None
    timezone: str = "UTC"
    release_version: Optional[str] = None
    deployed_at: Optional[str] = None
    metrics_summary: Optional[str] = None
    have_metrics: bool = False
    use_ai: bool = False
    deployment_verified: bool = False
    dry_run_reviewed: bool = False
    approver: Optional[str] = None


class ExecuteActionPayload(BaseModel):
    action_key: str
    confidence: float = 0.0
    deployed_before_onset: Optional[bool] = None
    service: str = "unknown"
    deployment_verified: bool = False
    dry_run_reviewed: bool = False
    approver: Optional[str] = None


@app.get("/")
def index() -> FileResponse:
    return FileResponse(UI_INDEX)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/auth/me")
def auth_me(
    authorization: Optional[str] = Header(default=None),
    aircas_session: Optional[str] = Cookie(default=None),
) -> dict[str, Any]:
    user = _current_user(authorization, aircas_session)
    return {"authenticated": user is not None, "user": user}


@app.post("/auth/login")
def auth_login(payload: LoginPayload, response: Response) -> dict[str, Any]:
    username = payload.username.strip().lower()
    record = _USERS.get(username)
    if not record or not _verify_password(payload.password, record["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token = secrets.token_urlsafe(24)
    user = _public_user(record)
    _SESSIONS[token] = user
    response.set_cookie(key="aircas_session", value=token, httponly=True, samesite="lax")
    return {"authenticated": True, "user": user}


@app.post("/auth/signup")
def auth_signup(payload: SignupPayload, response: Response) -> dict[str, Any]:
    username = payload.username.strip().lower()
    if len(username) < 2 or len(payload.password) < 4:
        raise HTTPException(status_code=422, detail="Username must be >= 2 chars and password >= 4 chars.")
    if username in _USERS:
        raise HTTPException(status_code=409, detail=f"User '{username}' already exists.")
    record = {
        "username": username,
        "display_name": (payload.display_name or username.title()).strip(),
        "role": payload.role,
        "password_hash": _hash_password(payload.password),
    }
    _USERS[username] = record
    token = secrets.token_urlsafe(24)
    user = _public_user(record)
    _SESSIONS[token] = user
    response.set_cookie(key="aircas_session", value=token, httponly=True, samesite="lax")
    return {"authenticated": True, "user": user}


@app.post("/auth/logout")
def auth_logout(
    response: Response,
    authorization: Optional[str] = Header(default=None),
    aircas_session: Optional[str] = Cookie(default=None),
) -> dict[str, str]:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif aircas_session:
        token = aircas_session
    if token:
        _SESSIONS.pop(token, None)
    response.delete_cookie("aircas_session")
    return {"status": "logged_out"}


@app.get("/audit")
def get_audit() -> dict[str, Any]:
    return {"entries": _AUDIT_HISTORY}


@app.get("/presets/{name}")
def get_preset(name: str) -> dict[str, Any]:
    if name == "report":
        return {
            "logs": (DATA / "sample_logs" / "report_scenario.log").read_text(encoding="utf-8"),
            "commits": json.loads((DATA / "commits.json").read_text(encoding="utf-8")),
            "past_incidents": json.loads((DATA / "incidents.json").read_text(encoding="utf-8")),
            "incident": {
                "service": "Payment service",
                "affected_users": 800,
                "service_status": "partially_unavailable",
                "business_critical": True,
                "data_loss": False,
            },
        }
    if name == "payment":
        inc = json.loads((DATA / "incidents" / "payment_incident.json").read_text(encoding="utf-8")).get("incident")
        return {
            "logs": (DATA / "sample_logs" / "payment_service.log").read_text(encoding="utf-8"),
            "commits": None,
            "past_incidents": None,
            "incident": inc,
        }
    raise HTTPException(status_code=404, detail=f"Unknown preset '{name}'")


def _resolve_approver(payload_approver: Optional[str], user: Optional[dict[str, str]]) -> Optional[str]:
    if user is None:
        return payload_approver
    return user["username"] if user["role"] == "approver" else None


@app.post("/investigate")
def investigate(
    payload: InvestigatePayload,
    authorization: Optional[str] = Header(default=None),
    aircas_session: Optional[str] = Cookie(default=None),
) -> dict[str, Any]:
    user = _current_user(authorization, aircas_session)
    ctx = GateContext(
        deployment_verified=payload.deployment_verified,
        dry_run_reviewed=payload.dry_run_reviewed,
        approver=_resolve_approver(payload.approver, user),
    )
    try:
        return run_investigation(
            log_text=payload.logs,
            incident=payload.incident,
            commits=payload.commits,
            past_incidents=payload.past_incidents,
            service=payload.service,
            have_metrics=payload.have_metrics,
            use_ai=payload.use_ai,
            gate_context=ctx,
            symptoms=payload.symptoms,
            repo_path=payload.repo_path,
            since=payload.since,
            use_builtin_history=payload.use_builtin_history,
            environment=payload.environment,
            incident_start=payload.incident_start,
            incident_end=payload.incident_end,
            timezone_name=payload.timezone,
            release_version=payload.release_version,
            deployed_at=payload.deployed_at,
            metrics_summary=payload.metrics_summary,
            gate=_GATE,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/actions/execute")
def execute_action(
    payload: ExecuteActionPayload,
    authorization: Optional[str] = Header(default=None),
    aircas_session: Optional[str] = Cookie(default=None),
) -> dict[str, Any]:
    user = _current_user(authorization, aircas_session)
    spec = ACTIONS.get(
        payload.action_key,
        ActionSpec(
            key=payload.action_key,
            description=payload.action_key.replace("_", " ").capitalize(),
            risk="medium",
            mutating=True,
            min_confidence=0.60,
        ),
    )
    if user is not None and spec.mutating and user["role"] != "approver":
        raise HTTPException(
            status_code=403,
            detail="Viewer accounts cannot approve or run system-changing actions. Sign in as an On-Call Approver.",
        )

    approver = _resolve_approver(payload.approver, user)
    ctx = GateContext(
        deployment_verified=payload.deployment_verified,
        dry_run_reviewed=payload.dry_run_reviewed,
        approver=approver,
    )
    decision = _GATE.evaluate(spec, payload.confidence, payload.deployed_before_onset, payload.service, ctx)
    if decision.status != "allowed":
        raise HTTPException(status_code=403, detail="; ".join(decision.reasons) or f"Action is {decision.status}")

    output = _GATE.execute(decision, payload.service, ctx)
    audit_item = {
        "ts": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "action": decision.key,
        "service": payload.service,
        "actor": approver or "anonymous",
        "output": output,
    }
    _AUDIT_HISTORY.insert(0, audit_item)
    return {"status": "executed", "output": output, "decision": decision.to_dict(), "audit": audit_item}
