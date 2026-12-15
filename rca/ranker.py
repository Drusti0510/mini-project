import json
import re
from datetime import datetime
from pathlib import Path

INCIDENT_DIR = Path(__file__).resolve().parent.parent / "data" / "incidents"
SIGNATURES_FILE = Path(__file__).resolve().parent.parent / "data" / "signatures.json"


# -----------------------------------------
# 1. CONFIDENCE CALCULATIONS
# -----------------------------------------

def calculate_confidence(evidence_weights, critical_missing=0):
    remaining = 1.0

    for weight in evidence_weights:
        remaining *= (1 - weight)

    confidence = 1 - remaining
    confidence -= 0.05 * critical_missing

    return max(0, min(confidence, 0.95))


def calculate_log_weight(matches):
    return 0.25 + 0.20 * min(1, matches / 10)


def calculate_commit_weight(commit_score, relevant):
    if not relevant or commit_score < 0.35:
        return 0

    return 0.55 * commit_score


def calculate_history_weight(similarity):
    return min(0.40, 0.8 * similarity)


# -----------------------------------------
# 2. INCIDENT SEVERITY CLASSIFICATION
# -----------------------------------------

def classify_severity(incident):
    affected_users = incident.get("affected_users", 0)
    service_status = incident.get("service_status", "operational")
    business_critical = incident.get("business_critical", False)
    data_loss = incident.get("data_loss", False)

    if data_loss:
        return "CRITICAL"

    if service_status == "unavailable" and business_critical:
        return "CRITICAL"

    if affected_users >= 1000:
        return "HIGH"

    if service_status in ("unavailable", "partially_unavailable"):
        return "MEDIUM"

    if affected_users > 0:
        return "LOW"

    return "LOW"


# -----------------------------------------
# 3. INCIDENT PRIORITY CLASSIFICATION
# -----------------------------------------

def classify_priority(severity):
    priority_mapping = {
        "CRITICAL": "P1",
        "HIGH": "P2",
        "MEDIUM": "P3",
        "LOW": "P4"
    }

    return priority_mapping.get(severity, "P4")


# -----------------------------------------
# 4. HELPER FUNCTION
# -----------------------------------------

def add_unique(items, new_items):
    for item in new_items:
        if item not in items:
            items.append(item)


# -----------------------------------------
# 5. EVIDENCE AND ROOT CAUSE RANKING
# -----------------------------------------

def build_hypotheses(log_results, commit_results, history_results,
                     critical_missing=None):
    evidence_list = []
    grouped = {}

    def add_evidence(cause, kind, summary, weight, ref):
        if weight <= 0:
            return

        evidence_id = f"E{len(evidence_list) + 1}"

        evidence = {
            "id": evidence_id,
            "kind": kind,
            "summary": summary,
            "weight": round(weight, 2),
            "ref": ref
        }

        evidence_list.append(evidence)

        if cause not in grouped:
            grouped[cause] = {
                "evidence": [],
                "weights": [],
                "missing_info": [],
                "verify_questions": [],
                "action_keys": [],
                "suspect_commit": None,
                "commit_message": None,
                "deployed_at": None,
                "incident_start": None,
                "deployed_before_onset": None
            }

        grouped[cause]["evidence"].append(evidence_id)
        grouped[cause]["weights"].append(weight)

    # Process log evidence
    for item in log_results:
        cause = item["cause"]

        add_evidence(
            cause,
            "log",
            item["summary"],
            calculate_log_weight(item["matches"]),
            item.get("ref", "")
        )

        if cause in grouped:
            add_unique(
                grouped[cause]["missing_info"],
                item.get("missing_info", [])
            )
            add_unique(
                grouped[cause]["verify_questions"],
                item.get("verify_questions", [])
            )
            add_unique(
                grouped[cause]["action_keys"],
                item.get("action_keys", [])
            )

    # Process code change evidence
    for item in commit_results:
        cause = item["cause"]

        add_evidence(
            cause,
            "change",
            item["summary"],
            calculate_commit_weight(
                item["commit_score"],
                item["relevant"]
            ),
            item.get("ref", "")
        )

        if cause in grouped:
            group = grouped[cause]

            add_unique(
                group["missing_info"],
                item.get("missing_info", [])
            )
            add_unique(
                group["verify_questions"],
                item.get("verify_questions", [])
            )
            add_unique(
                group["action_keys"],
                item.get("action_keys", [])
            )

            if group["suspect_commit"]:
                continue  # items arrive best first: keep the strongest suspect

            group["suspect_commit"] = item.get("sha")
            group["commit_message"] = item.get("message")
            group["deployed_at"] = item.get("deployed_at")
            group["incident_start"] = item.get("incident_start")

            deployed = item.get("deployed_at")
            started = item.get("incident_start")

            if deployed and started:
                try:
                    deployed_time = datetime.fromisoformat(deployed)
                    incident_time = datetime.fromisoformat(started)

                    group["deployed_before_onset"] = (
                        deployed_time <= incident_time
                    )
                except ValueError:
                    group["deployed_before_onset"] = None

    # Process historical incident evidence
    for item in history_results:
        cause = item["cause"]

        add_evidence(
            cause,
            "history",
            item["summary"],
            calculate_history_weight(item["similarity"]),
            item.get("ref", "")
        )

    # Calculate root cause confidence
    hypotheses = []

    for cause, group in grouped.items():
        confidence = calculate_confidence(
            group["weights"],
            len(group["missing_info"])
            if critical_missing is None else critical_missing
        )

        hypotheses.append({
            "category": cause,
            "title": cause,
            "confidence": round(confidence, 2),
            "evidence": group["evidence"],
            "missing_info": group["missing_info"],
            "verify_questions": group["verify_questions"],
            "action_keys": group["action_keys"],
            "suspect_commit": group["suspect_commit"],
            "commit_message": group["commit_message"],
            "deployed_at": group["deployed_at"],
            "incident_start": group["incident_start"],
            "deployed_before_onset": group["deployed_before_onset"]
        })

    hypotheses.sort(
        key=lambda item: item["confidence"],
        reverse=True
    )

    return evidence_list, hypotheses


# -----------------------------------------
# 5b. LIVE INVESTIGATION (report sections 4.2, 4.4, 7.7)
# -----------------------------------------

def load_signatures(path: Path = SIGNATURES_FILE) -> dict:
    """Load failure signatures from JSON config."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


# Adding a failure type is data, not code: add one entry in data/signatures.json.
SIGNATURES = load_signatures()

REGRESSION = {
    "title": "Code change regression (cause not classified)",
    "actions": ["verify_deployment", "rollback_deployment"],
    "verify": ["Read the diff: what behaviour changed in this function?"],
}


def match_templates(templates, signature):
    """WARN/ERROR templates (Member 1 dicts) that fit one failure signature."""
    return [
        t for t in templates
        if t["level"] in ("WARN", "ERROR") and any(
            re.search(p, t["example"], re.I) for p in signature["log_patterns"])
    ]


def find_missing(total_entries, frames, scores, hits, have_metrics, n_commits):
    """Report gaps instead of guessing. Only critical gaps lower confidence."""
    missing = []

    def add(item, critical, how):
        missing.append({"item": item, "critical": critical, "how": how})

    if not frames:
        add("No stack trace in the logs, so failures cannot be tied to code.", True,
            "Enable stack traces in the error logger.")
    if n_commits == 0:
        add("No code-change or deploy records for the window.", True,
            "Connect the CI/CD or git history for this service.")
    elif any(s.commit.deployed_at is None for s in scores):
        add("Some commits have no deploy timestamp, so timing evidence is weak.", False,
            "Join commits to the CD pipeline's deploy events.")
    if any(not s.commit.patch for s in scores):
        add("Diffs are missing for some commits, so edits near the failing line are unseen.",
            False, "Fetch patches from the git host.")
    if not hits:
        add("No similar past incident found.", False,
            "Index more post-mortems; this may be a novel failure.")
    if not have_metrics:
        add("No metrics supplied (pool usage, error rate, latency, CPU/memory).", False,
            "Attach Prometheus queries for the incident window.")
    if total_entries < 20:
        add("Very few log lines; the sample may be unrepresentative.", True,
            "Widen the time window or add the other services' logs.")
    return missing


def rank(templates, scores, hits, missing, onset=None):
    """Member 1 templates + Member 2 scores and hits -> (evidence, hypotheses)."""
    logs, commits, history, used = [], [], [], set()
    categories = {}

    for category, sig in SIGNATURES.items():
        matched = match_templates(templates, sig)
        similar = [h for h in hits if h.incident.category == category]
        if not matched and not similar:
            continue
        title = sig["title"]
        categories[title] = category

        if matched:
            count = sum(t["count"] for t in matched)
            top = max(matched, key=lambda t: (t["level"] == "ERROR", t["count"]))
            logs.append({
                "cause": title, "matches": count, "ref": top["template_id"],
                "summary": f'{count} warning/error lines match this failure type; dominant '
                           f'pattern {top["template_id"]}: "{top["pattern"]}" '
                           f'first seen {top["first_seen"]}',
            })

        for s in scores:  # best first
            text = s.removed_text + " " + s.commit.message.lower()
            if s.score >= 0.35 and any(t in text for t in sig["change_terms"]):
                commits.append(_commit_item(
                    s, title, onset, s.score,
                    "edits" if s.location else "is a recent change",
                    ", and removes cleanup code" if s.removes_cleanup else ""))
                used.add(s.commit.sha)

        for h in similar[:1]:
            history.append({
                "cause": title, "similarity": h.similarity, "ref": h.incident.id,
                "summary": f"Similar incident {h.incident.id} (similarity {h.similarity:.2f}): "
                           f"root cause '{h.incident.root_cause}'; fix '{h.incident.fix}'",
            })

    # strong change signals that no failure type explained, one hypothesis each
    for s in scores:
        if s.score >= 0.5 and s.location and s.commit.sha not in used:
            title = f'{REGRESSION["title"]}: {s.commit.sha[:7]}'
            categories[title] = "change_induced_regression"
            # report weight for an unexplained change is 0.5 x score (not 0.55)
            commits.append(_commit_item(
                s, title, onset, s.score * 0.5 / 0.55, "touches",
                " but has no matching failure signature"))

    critical = sum(1 for m in missing if m["critical"])
    evidence, hypotheses = build_hypotheses(logs, commits, history, critical_missing=critical)

    for h in hypotheses:
        category = categories[h["title"]]
        sig = SIGNATURES.get(category, REGRESSION)
        h["category"] = category
        h["action_keys"] = list(sig["actions"])
        h["verify_questions"] = list(sig["verify"])
        h["missing_info"] = [m["item"] for m in missing]

    return evidence, hypotheses


def _commit_item(s, cause, onset, weight_score, verb, note):
    where = f"{s.location[0]}:{s.location[1]}, a frame in the failing stack" if s.location else "in this service"
    when = (f"deployed {s.minutes_before_onset:.0f} min before the errors began"
            if s.minutes_before_onset is not None else "deploy time unknown")
    return {
        "cause": cause, "relevant": True, "commit_score": weight_score,
        "summary": f'Commit {s.commit.sha[:7]} "{s.commit.message}" {verb} {where}{note}; {when}.',
        "ref": s.commit.sha, "sha": s.commit.sha, "message": s.commit.message,
        "deployed_at": s.commit.deployed_at.isoformat() if s.commit.deployed_at else None,
        "incident_start": onset,
    }


# -----------------------------------------
# 6. LOAD JSON INVESTIGATION DATA
# -----------------------------------------

def load_incident_data(file_path="incident_data.json"):
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            data = json.load(file)

        incident = data.get("incident", {})

        logs = data.get("logs", [])
        commits = data.get("commits", [])
        history = data.get("history", [])

        severity = classify_severity(incident)
        priority = classify_priority(severity)

        evidence_list, hypotheses = build_hypotheses(
            logs,
            commits,
            history
        )

        incident_report = {
            "service": incident.get("service", "Unknown service"),
            "affected_users": incident.get("affected_users", 0),
            "severity": severity,
            "priority": priority
        }

        return evidence_list, hypotheses, incident_report

    except FileNotFoundError:
        raise FileNotFoundError(
            f"Could not find {file_path}. "
            "Keep it in the same folder as ranker.py."
        )

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON in {file_path}: {error}"
        )


# -----------------------------------------
# 7. DISPLAY INVESTIGATION REPORT
# -----------------------------------------

def display_report(evidence_list, hypotheses, incident_report):
    print("\n===================================")
    print("AIRCAS - INCIDENT INVESTIGATION")
    print("===================================")

    print("\nINCIDENT DETAILS")

    print("Service:", incident_report["service"])
    print("Affected users:", incident_report["affected_users"])
    print("Severity:", incident_report["severity"])
    print("Priority:", incident_report["priority"])

    print("\nEVIDENCE FOUND")

    for evidence in evidence_list:
        print(
            f'{evidence["id"]} - {evidence["summary"]}'
        )

    print("\nROOT CAUSE RANKING")

    for hypothesis in hypotheses:
        print(
            f'{hypothesis["title"]} - '
            f'Confidence: {hypothesis["confidence"]}'
        )


# -----------------------------------------
# 8. SELECT INCIDENT AND RUN PROGRAM
# -----------------------------------------

if __name__ == "__main__":
    print("\n========== AIRCAS TEST MENU ==========")
    print("1. Login Service Incident")
    print("2. Payment Service Incident")

    choice = input("\nChoose an incident (1 or 2): ").strip()

    if choice == "1":
        selected_file = INCIDENT_DIR / "incident_data.json"

    elif choice == "2":
        selected_file = INCIDENT_DIR / "payment_incident.json"

    else:
        print("\nInvalid choice. Please enter 1 or 2.")
        raise SystemExit

    try:
        evidence_list, hypotheses, incident_report = (
            load_incident_data(selected_file)
        )

        display_report(
            evidence_list,
            hypotheses,
            incident_report
        )

    except (FileNotFoundError, ValueError, KeyError) as error:
        print("\nERROR:", error)

