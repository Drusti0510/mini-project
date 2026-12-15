"""Run the combined system:
    python run_pipeline.py [logfile] [--incident FILE] [--commits FILE] [--incidents FILE] [--ai] [--out FILE]
"""
import argparse
import json
from pathlib import Path

from rca.pipeline import run_investigation

ROOT = Path(__file__).resolve().parent


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("logfile", nargs="?", default=ROOT / "data/sample_logs/payment_service.log")
    p.add_argument("--incident", help='JSON with an "incident" object')
    p.add_argument("--commits", help="JSON list of commits (see HANDOVER.md)")
    p.add_argument("--incidents", help="JSON list of past incidents (see HANDOVER.md)")
    p.add_argument("--service", help="service id used to filter commits")
    p.add_argument("--metrics", action="store_true", help="metrics were reviewed")
    p.add_argument("--ai", action="store_true", help="use local Ollama for explanations")
    p.add_argument("--out", help="write the JSON result to this file")
    a = p.parse_args()

    result = run_investigation(
        Path(a.logfile).read_text(encoding="utf-8"),
        incident=load(a.incident).get("incident") if a.incident else None,
        commits=a.commits,
        past_incidents=a.incidents,
        service=a.service,
        have_metrics=a.metrics,
        use_ai=a.ai,
    )
    text = json.dumps(result, indent=2)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print("saved", a.out)
    else:
        print(text)


if __name__ == "__main__":
    main()
