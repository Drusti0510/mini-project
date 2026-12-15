# AIRCAS: AI-Powered Investigation and Root Cause Analysis System

Analyses incident logs, stack traces, recent code changes and historical incidents to rank
probable root causes, flag missing information, and gate recovery actions behind a safety policy.

> Scope: verified only on a synthetic payment-service scenario. Confidence values are heuristic
> scores, not calibrated probabilities. Live Loki/Prometheus/Git-provider integrations are not claimed.

## Team and ownership

| Member | Branch | Files |
|---|---|---|
| 1 | feature/log-analysis | rca/logs.py, rca/stacktrace.py |
| 2 | feature/change-analysis | rca/changes.py, rca/history.py |
| 3 | feature/ai-engine | rca/ranker.py, rca/llm.py |
| 4 | feature/integration | rca/safety.py, rca/pipeline.py, rca/loaders.py, api.py, frontend/index.html, Docker files |

Shared contract: `rca/models.py` (change only by team agreement). All timestamps are UTC.
Per-member notes: [docs/member1.md](docs/member1.md), [docs/HANDOVER.md](docs/HANDOVER.md).

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest
```

## Run

```bash
python run_demo.py                # end-to-end report scenario + safety gate
uvicorn api:app --reload          # Web UI at http://127.0.0.1:8000 (API docs at /docs)
```

## Known limitations
- Confidence is a heuristic score, not a probability.
- The report scenario (85% / 30%) is a synthetic reconstruction whose values were chosen to
  reproduce the report. It is not independent evidence of accuracy.
- The approval inputs of the safety gate (deployment verified, dry run reviewed, approver) are
  supplied by the caller. A real deployment must set them server-side after authenticating the approver.
- "Run Action" in the UI only simulates an action; nothing is executed against a real system.
- Tested on synthetic data only. No live Ollama model was run; the AI explanation falls back to a template.
- Evaluation (20+ past incidents, leave-one-out top-1 / top-3) is not done yet.
