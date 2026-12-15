"""Runs the full end-to-end report scenario and safety gate demo."""
from __future__ import annotations

import json
from pathlib import Path

from rca.pipeline import run_investigation

DATA = Path(__file__).resolve().parent / "data"


def main() -> None:
    result = run_investigation(
        log_text=(DATA / "sample_logs" / "report_scenario.log").read_text(encoding="utf-8"),
        commits=DATA / "commits.json",
        past_incidents=DATA / "incidents.json",
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
