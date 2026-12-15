"""Evaluate AIRCAS accuracy on labeled incident cases (Part 6).

Usage:
    python evaluate.py
    python evaluate.py --cases-dir data/eval_cases --json
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from rca.pipeline import run_investigation

ROOT = Path(__file__).resolve().parent
DEFAULT_CASES_DIR = ROOT / "data" / "eval_cases"


@dataclass
class CaseResult:
    name: str
    kind: str                  # "known" | "unknown"
    expected: str              # category name or "unknown"
    predicted_top3: list[str]
    classification: str
    top1_correct: bool
    top3_correct: bool
    abstained_correctly: Optional[bool] = None


@dataclass
class EvalSummary:
    total_cases: int
    known_cases: int
    unknown_cases: int
    top1_correct: int
    top3_correct: int
    abstained_correct: int
    top1_accuracy: float
    top3_accuracy: float
    abstention_accuracy: float
    results: list[CaseResult] = field(default_factory=list)
    disclaimer: str = (
        "SYNTHETIC BENCHMARK ONLY: These evaluation cases are made up until real incident "
        "data is added. Model rules and thresholds were not tuned on these cases."
    )

    def to_dict(self) -> dict:
        return {
            "total_cases": self.total_cases,
            "known_cases": self.known_cases,
            "unknown_cases": self.unknown_cases,
            "top1_correct": self.top1_correct,
            "top3_correct": self.top3_correct,
            "abstained_correct": self.abstained_correct,
            "top1_accuracy": round(self.top1_accuracy, 3),
            "top3_accuracy": round(self.top3_accuracy, 3),
            "abstention_accuracy": round(self.abstention_accuracy, 3),
            "disclaimer": self.disclaimer,
            "results": [asdict(r) for r in self.results],
        }


def _find_log_file(case_dir: Path) -> Path:
    for name in ("logs.log", "logs.txt", "logs.jsonl", "logs.csv"):
        p = case_dir / name
        if p.is_file():
            return p
    raise FileNotFoundError(f"No log file found in {case_dir}")


def evaluate_cases(
    cases_dir: Path = DEFAULT_CASES_DIR,
    past_incidents: Optional[Path] = None,
) -> EvalSummary:
    case_dirs = sorted(d for d in Path(cases_dir).iterdir() if d.is_dir())
    if not case_dirs:
        raise FileNotFoundError(f"No evaluation case folders found in {cases_dir}")

    results: list[CaseResult] = []
    known_total = 0
    unknown_total = 0
    top1_hits = 0
    top3_hits = 0
    abstain_hits = 0

    for cdir in case_dirs:
        expected_data = json.loads((cdir / "expected.json").read_text(encoding="utf-8"))
        expected = expected_data.get("expected_category") or "unknown"
        log_text = _find_log_file(cdir).read_text(encoding="utf-8")
        commits_path = cdir / "commits.json"
        commits = commits_path if commits_path.is_file() else None

        out = run_investigation(
            log_text=log_text,
            commits=commits,
            past_incidents=past_incidents,
        )
        preds = [h["category"] for h in out.get("hypotheses", [])[:3]]
        classification = out.get("classification", "none")

        if expected == "unknown":
            unknown_total += 1
            abstained = len(preds) == 0
            if abstained:
                abstain_hits += 1
            results.append(
                CaseResult(
                    name=cdir.name,
                    kind="unknown",
                    expected="unknown",
                    predicted_top3=preds,
                    classification=classification,
                    top1_correct=abstained,
                    top3_correct=abstained,
                    abstained_correctly=abstained,
                )
            )
        else:
            known_total += 1
            t1 = bool(preds) and preds[0] == expected
            t3 = expected in preds
            if t1:
                top1_hits += 1
            if t3:
                top3_hits += 1
            results.append(
                CaseResult(
                    name=cdir.name,
                    kind="known",
                    expected=expected,
                    predicted_top3=preds,
                    classification=classification,
                    top1_correct=t1,
                    top3_correct=t3,
                )
            )

    return EvalSummary(
        total_cases=len(results),
        known_cases=known_total,
        unknown_cases=unknown_total,
        top1_correct=top1_hits,
        top3_correct=top3_hits,
        abstained_correct=abstain_hits,
        top1_accuracy=(top1_hits / known_total) if known_total else 0.0,
        top3_accuracy=(top3_hits / known_total) if known_total else 0.0,
        abstention_accuracy=(abstain_hits / unknown_total) if unknown_total else 0.0,
        results=results,
    )


def format_report(summary: EvalSummary) -> str:
    lines = [
        "AIRCAS Evaluation Report",
        "========================",
        f"NOTICE: {summary.disclaimer}",
        "",
        f"Known failure cases     : {summary.known_cases}",
        f"  Top-1 accuracy        : {summary.top1_correct}/{summary.known_cases} ({summary.top1_accuracy:.1%})",
        f"  Top-3 accuracy        : {summary.top3_correct}/{summary.known_cases} ({summary.top3_accuracy:.1%})",
        f"Healthy / unknown cases : {summary.unknown_cases}",
        f"  \"I don't know\" rate   : {summary.abstained_correct}/{summary.unknown_cases} ({summary.abstention_accuracy:.1%})",
        "",
        "Per-case breakdown:",
    ]
    for r in summary.results:
        if r.kind == "unknown":
            status = "PASS (abstained)" if r.abstained_correctly else f"FAIL (guessed {r.predicted_top3})"
        else:
            status = "TOP-1" if r.top1_correct else ("TOP-3" if r.top3_correct else "MISS")
        lines.append(f"  - {r.name:30s} expected={r.expected:30s} preds={r.predicted_top3} -> {status}")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Evaluate AIRCAS on labeled incident cases.")
    p.add_argument("--cases-dir", type=Path, default=DEFAULT_CASES_DIR)
    p.add_argument("--incidents", type=Path, default=None, help="Optional past incidents JSON")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = p.parse_args(argv)

    summary = evaluate_cases(cases_dir=args.cases_dir, past_incidents=args.incidents)
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2))
    else:
        print(format_report(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
