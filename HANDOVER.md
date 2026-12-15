# AIRCAS - Handover to Member 4

## Status against the work plan
| Member | Files | State |
|---|---|---|
| 1 | rca/logs.py, stacktrace.py | Done; small fixes below |
| 2 | rca/changes.py, history.py | Done; path matching fixed |
| 3 | rca/ranker.py, llm.py | Done; gaps against the plan and report filled |
| Shared | rca/models.py | Commit, Incident, Evidence, Hypothesis added |
| 4 (starter only) | rca/pipeline.py, rca/safety.py, run_pipeline.py, run_demo.py | Use, change or replace |
| 4 (not built) | rca/loaders.py, api.py, frontend/app.py, Dockerfile, docker-compose.yml | Yours |

## Changes made to members' code (owners should review)
- logs.py: also reads "LEVEL payment-service message" (no colon), the report's log format.
- stacktrace.py: relative sqlalchemy/gunicorn/urllib3 paths count as library code; parse_exception added.
- changes.py: path matching compares whole folder/file segments ("b.py" no longer matches "db.py").
- ranker.py: added failure signatures, missing-information detector and rank() for live data;
  only critical gaps lower confidence; strongest commit stays the suspect; an unavailable service
  is no longer rated below a partially unavailable one (now MEDIUM).
- llm.py: explain_investigation(hypotheses, evidence, gaps); rejects incident ids, commit hashes,
  file names and common commands that were not supplied.

## Run
    pip install -r requirements.txt
    python -m pytest
    python run_demo.py                 # report scenario + safety gate
    python run_pipeline.py             # Member 1 sample log, logs only
    python run_pipeline.py data/sample_logs/report_scenario.log --commits data/commits.json --incidents data/incidents.json

## Interfaces
    parse_logs(text) / mine_templates(entries) / find_incident_onset(entries, templates)   # Member 1
    parse_stacktrace(trace_text)
    load_commits(source) / score_commits(commits, frames, onset)                            # Member 2
    load_incidents(source) / retrieve_similar_incidents(symptoms, incidents)
    ranker.find_missing(total_entries, frames, scores, hits, have_metrics, n_commits)      # Member 3
    ranker.rank(templates, scores, hits, missing, onset) -> (evidence, hypotheses)
    ranker.build_hypotheses(log_results, commit_results, history_results) -> (evidence, hypotheses)
    llm.explain_investigation(hypotheses, evidence, gaps)

Starter entry point:
    run_investigation(log_text, incident=None, commits=None, past_incidents=None,
                      service=None, have_metrics=False, use_ai=False) -> dict

The plan asks for investigate(log_text, commits, incidents); rename or wrap as you prefer.
Results are JSON-compatible dicts. build_hypotheses returns a (evidence, hypotheses) pair.

## Data
- data/sample_logs/report_scenario.log, data/commits.json, data/incidents.json:
  synthetic RECONSTRUCTION of the report's example (make_report_scenario.py). Some values were
  chosen so it reproduces 85% and 30%. It is not independent proof of accuracy.
- data/sample_logs/payment_service.log: Member 1's sample (different dates and file paths).
  No commits or incidents match it. The team should settle on one shared scenario.
- data/incidents/*.json: Member 3's hand-written fixtures for "python -m rca.ranker" / "rca.llm".
- INC similarity here differs from the report's 0.50; the history weight is capped at 0.40 either way.

## Limits
- Confidence is a heuristic score, not a probability.
- The grounding check covers ids, hashes, files and some commands. It cannot verify every sentence.
- Tested on synthetic data only, with and without Drain3. No live Ollama model was run.
- Only the first ERROR stack trace is used for commit matching.
- Report evaluation work is not done: 20+ past incidents, leave-one-out hit@3, top-1/top-3 accuracy.
- Git repository, feature branches and pull requests are for the team to set up.
