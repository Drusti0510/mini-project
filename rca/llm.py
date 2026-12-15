import json
import re
import urllib.request
import urllib.error
from pathlib import Path

from . import ranker
from .redact import RedactResult, redact_text

INCIDENT_DIR = Path(__file__).resolve().parent.parent / "data" / "incidents"


OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen2.5:3b"


def get_hypothesis_evidence(hypothesis, evidence_list):
    """Return only the evidence belonging to one hypothesis."""

    evidence_ids = hypothesis.get("evidence", [])

    if isinstance(evidence_ids, str):
        evidence_ids = [evidence_ids]

    selected = []

    for evidence in evidence_list:
        if evidence.get("id") in evidence_ids:
            selected.append(evidence)

    return selected


def generate_structured_sections(hypothesis):
    """Display missing information, questions and actions from project data."""

    report = []

    report.append("\nMISSING TECHNICAL INFORMATION:")

    missing = hypothesis.get("missing_info", [])

    if missing:
        for item in missing:
            report.append("- " + str(item))
    else:
        report.append("- No major missing information recorded.")

    report.append("\nQUESTIONS FOR ENGINEER:")

    questions = hypothesis.get("verify_questions", [])

    if questions:
        for question in questions:
            report.append("- " + str(question))
    else:
        report.append("- No specific verification questions recorded.")

    report.append("\nRECOMMENDED INVESTIGATION ACTIONS:")

    actions = hypothesis.get("action_keys", [])

    if actions:
        for action in actions:
            report.append("- " + str(action))
    else:
        report.append("- Review the available evidence.")

    return "\n".join(report)


def generate_template_explanation(hypothesis, evidence_list):
    """Create a safe explanation without using AI."""

    selected = get_hypothesis_evidence(
        hypothesis,
        evidence_list
    )

    title = hypothesis.get("title", "Unknown root cause")
    confidence = hypothesis.get("confidence", 0)

    report = []

    report.append("POSSIBLE ROOT CAUSE:")
    report.append(title)

    report.append("\nREASONING:")
    report.append(
        "The heuristic confidence score of "
        + str(round(confidence, 2))
        + " suggests this possible root cause."
    )

    report.append("\nSUPPORTING EVIDENCE:")

    if selected:
        for evidence in selected:
            report.append(
                "- ["
                + evidence.get("id", "Unknown")
                + "] "
                + evidence.get("summary", "No summary available")
            )
    else:
        report.append("- No supporting evidence available.")

    report.append(
        generate_structured_sections(hypothesis)
    )

    return "\n".join(report)


REFERENCE_PATTERNS = (
    r"\bINC-\d+\b",                                      # incident ids
    r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b",  # commit hashes
    r"\b[\w/\-]+\.(?:py|java|js|ts|ya?ml|json|sql)\b",       # file names
    r"\b(?:kubectl|docker|helm|systemctl|alembic|sudo|rm -rf)\b",  # commands
)


def find_unsupported_references(explanation, evidence_list, hypothesis, gaps=None):
    """Incident ids, commit hashes, files and commands that the investigation never supplied."""
    supplied = " ".join(
        [str(e.get("summary", "")) + " " + str(e.get("ref", ""))
         for e in get_hypothesis_evidence(hypothesis, evidence_list)]
        + [str(hypothesis.get("title", ""))]
        + [str(x) for x in hypothesis.get("verify_questions", [])]
        + [str(x) for x in (gaps or [])]
    ).lower()
    found = []
    for pattern in REFERENCE_PATTERNS:
        for token in re.findall(pattern, explanation, re.I):
            if token.lower() not in supplied:
                found.append(token)
    return found


def validate_explanation(explanation, evidence_list, hypothesis, gaps=None):
    """Check that AI citations belong to the current hypothesis."""

    if not explanation or not explanation.strip():
        return False, "AI returned an empty explanation."

    selected = get_hypothesis_evidence(
        hypothesis,
        evidence_list
    )

    allowed_ids = {
        evidence.get("id")
        for evidence in selected
    }

    cited_ids = re.findall(
        r"\bE\d+\b",
        explanation
    )

    if not cited_ids:
        return False, "AI did not cite any evidence IDs."

    for evidence_id in cited_ids:
        if evidence_id not in allowed_ids:
            return False, (
                "AI cited invalid or unrelated evidence ID: "
                + evidence_id
            )

    unsupported = find_unsupported_references(
        explanation, evidence_list, hypothesis, gaps
    )

    if unsupported:
        return False, (
            "AI mentioned references that were not supplied: "
            + ", ".join(unsupported)
        )

    return True, "Evidence ID and reference validation passed."


def build_ai_prompt(hypothesis, evidence_list, gaps=None) -> tuple[str, RedactResult]:
    """Build and PII-redact the prompt before it is sent to the AI model."""
    selected = get_hypothesis_evidence(
        hypothesis,
        evidence_list
    )

    evidence_text = ""

    for evidence in selected:
        evidence_text += (
            evidence.get("id", "")
            + ": "
            + evidence.get("summary", "")
            + "\n"
        )

    raw_prompt = f"""
You are an assistant helping software engineers investigate
software service incidents.

Explain the following possible root cause using ONLY the
provided evidence.

POSSIBLE ROOT CAUSE:
{hypothesis.get("title", "Unknown")}

CONFIDENCE SCORE:
{hypothesis.get("confidence", 0)}

AVAILABLE EVIDENCE:
{evidence_text}

MISSING INFORMATION:
{chr(10).join(str(g) for g in (gaps or [])) or "None recorded"}

IMPORTANT RULES:
1. Do not invent facts.
2. Do not introduce evidence that is not provided.
3. Cite the evidence IDs exactly as written, such as [E1].
4. Cite at least one relevant evidence ID.
5. Do not claim that the root cause is confirmed.
6. Explain that the confidence score is heuristic.

Write these three sections:

POSSIBLE ROOT CAUSE:
REASONING:
SUPPORTING EVIDENCE:

Keep the explanation clear and concise.
"""
    redacted = redact_text(raw_prompt)
    return redacted.text, redacted


def generate_ai_explanation(hypothesis, evidence_list, gaps=None):
    """Ask the local Qwen model to explain a root cause (always redacting PII first)."""

    selected = get_hypothesis_evidence(
        hypothesis,
        evidence_list
    )

    if not selected:
        return None, "No supporting evidence was supplied to AI."

    prompt, _ = build_ai_prompt(hypothesis, evidence_list, gaps)

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.1
        }
    }

    try:
        request = urllib.request.Request(
            OLLAMA_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        with urllib.request.urlopen(
            request,
            timeout=120
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

        explanation = result.get("response", "").strip()

        if not explanation:
            return None, "Qwen returned an empty response."

        return explanation, None

    except urllib.error.HTTPError as error:
        return None, "Ollama HTTP error: " + str(error)

    except urllib.error.URLError as error:
        return None, "Ollama connection error: " + str(error)

    except Exception as error:
        return None, "AI error: " + str(error)


def explain_investigation(hypotheses, evidence_list, gaps=None):
    """Explain a hypothesis (or the top one of a ranked list), with safe fallback.

    gaps : missing-information items, as strings or {"item": ...} dicts.
    """

    if isinstance(hypotheses, list):
        if not hypotheses:
            return {
                "source": "Safe Template Fallback",
                "validation": "Not run - nothing to explain.",
                "explanation": "No hypothesis reached the evidence threshold."
            }
        hypothesis = hypotheses[0]
    else:
        hypothesis = hypotheses

    gaps = [g["item"] if isinstance(g, dict) else str(g) for g in (gaps or [])]

    if gaps:
        hypothesis = dict(hypothesis, missing_info=gaps)

    _, redaction = build_ai_prompt(hypothesis, evidence_list, gaps)

    ai_explanation, error = generate_ai_explanation(
        hypothesis,
        evidence_list,
        gaps
    )

    if ai_explanation:
        valid, validation_message = validate_explanation(
            ai_explanation,
            evidence_list,
            hypothesis,
            gaps
        )

        if valid:
            complete_explanation = (
                ai_explanation
                + "\n"
                + generate_structured_sections(hypothesis)
            )

            return {
                "source": "Local Qwen AI",
                "validation": validation_message,
                "redacted": redaction.to_dict(),
                "explanation": complete_explanation
            }

        error = validation_message

    template = generate_template_explanation(
        hypothesis,
        evidence_list
    )

    return {
        "source": "Safe Template Fallback",
        "validation": "PASSED - Template uses supplied evidence.",
        "redacted": redaction.to_dict(),
        "error": error,
        "explanation": template
    }


def main():

    print("\n========== AIRCAS TEST MENU ==========")
    print("1. Login Service Incident")
    print("2. Payment Service Incident")

    choice = input("\nChoose an incident (1 or 2): ").strip()

    if choice == "1":
        selected_file = INCIDENT_DIR / "incident_data.json"

    elif choice == "2":
        selected_file = INCIDENT_DIR / "payment_incident.json"

    else:
        print("Invalid choice. Please select 1 or 2.")
        return

    print("\nReceiving investigation results...")

    try:
        evidence_list, hypotheses, incident_report = (
            ranker.load_incident_data(selected_file)
        )

    except Exception as error:
        print("\nINVESTIGATION ERROR:", error)
        return

    print("\n===================================")
    print("AIRCAS - INCIDENT INVESTIGATION")
    print("===================================")

    print("\nINCIDENT DETAILS")
    print("Service:", incident_report.get("service"))
    print("Affected users:", incident_report.get("affected_users"))
    print("Severity:", incident_report.get("severity"))
    print("Priority:", incident_report.get("priority"))

    print("\nEVIDENCE FOUND")

    for evidence in evidence_list:
        print(
            evidence.get("id"),
            "-",
            evidence.get("summary")
        )

    print("\nROOT CAUSE RANKING")

    for hypothesis in hypotheses:
        print(
            hypothesis.get("title"),
            "- Confidence:",
            round(hypothesis.get("confidence", 0), 2)
        )

    print("\n===================================")
    print("AIRCAS - INCIDENT INVESTIGATION REPORT")
    print("===================================")

    for hypothesis in hypotheses:

        result = explain_investigation(
            hypothesis,
            evidence_list
        )

        print("\n-----------------------------------")
        print("ROOT CAUSE INVESTIGATION")
        print("-----------------------------------")

        print("Evidence ID validation:", result["validation"])
        print("Explanation source:", result["source"])

        if result.get("error"):
            print("Reason for fallback:", result["error"])

        print("\n" + result["explanation"])


if __name__ == "__main__":
    main()

