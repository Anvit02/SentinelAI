# SentinelAI - AI Security Operations Agent

A local-first security investigation system with a FastAPI backend, deterministic risk scoring, persistent investigation reports, and a React dashboard.

**Status · v0.8.0 prototype in active development.** The demo uses synthetic security events.

## Run the backend

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Open http://localhost:8000/docs.

The backend uses SQLite by default. To use PostgreSQL, copy `.env.example` to
`.env` in the project root, set a local demo password, and run
`docker compose up -d --wait db` from that root. Before starting Uvicorn,
set `DATABASE_URL` in the backend terminal to
`postgresql+psycopg://sentinel:<password>@127.0.0.1:5432/sentinelai`.
Use the same password in both places and URL-encode it in the connection
string if it contains reserved characters. An existing PostgreSQL volume
retains the password set when it was first initialized.

## Run the dashboard

```bash
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173.

Try **Investigate** on the **Brute Force** demo event (`evt-002`).
The report shows the rule score, supporting evidence, recommended analyst
actions, and the authentication model result. To reopen or update a saved
case, use **Investigations** in the sidebar.

## Run checks

- From `backend`, run `python -m pytest -q`.
- From `frontend`, run `npm run build`.

## What works

- View seeded synthetic security events
- Run investigations with explainable evidence and rule-based risk scores
- Reopen saved reports and update analyst review status
- Inspect recommended actions without executing them
- Health check and automated backend tests

## Generate labeled telemetry

From `backend`, run:

```bash
python -m app.telemetry --count 500 --seed 42 --output telemetry.jsonl
```

The command creates a new JSONL file. Each row contains a sample ID, an
`event` payload compatible with `POST /api/events`, and separate
`ground_truth` labels for offline evaluation. The same seed and count produce
the same output. Legitimate and suspicious retry bursts overlap in failed
login counts so that a count threshold alone cannot perfectly separate them.
Generation works offline and leaves the dashboard database untouched.
Use the `event` field alone as detector input to keep labels out of scoring.

## Evaluate authentication detection

From `backend`, run `python -m app.evaluate_detection`. The evaluator compares
the existing rule engine at 25 points against a supervised retry-count
histogram model at a score of 0.5, and an unsupervised Isolation Forest.
Both models train on 5,000 synthetic events and the evaluator
evaluates chronologically on 2,000 events generated with a different seed.
The run reports confusion counts, precision, recall, and F1. It uses
an in-memory database.

| Detector | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| Existing rules | 100.0% | 44.3% | 61.4% |
| Authentication model | 83.1% | 56.3% | 67.1% |
| Isolation Forest | 58.9% | 48.4% | 53.1% |

Isolation Forest uses log-transformed failed attempts and the account's
count of failed-login events in the 15 minutes ending at that event. It
fits without labels and uses a 10% training contamination setting.
Higher scores indicate more unusual activity. On the held-out synthetic
set, ROC AUC was 0.875 and average precision was 0.403. The report
displays the score, threshold, and feature values for analyst review.
Backfilled telemetry can change historical features when reports reopen.

Authentication investigation reports show the model's result alongside the
rule score. The model reads the retry count and learns from synthetic labels.
Its score describes patterns in the generator and has no established
calibration on operational logs. The existing rules still determine report
severity and recommendations. Reports created before v0.8 compute supplemental analysis from the event.
Newly ingested events retain the analysis calculated at ingestion.

## Evaluate supervised threat classification

From `backend`, run `python -m app.classifier`. The classifier labels
authentication events as routine or suspicious. It uses log-transformed
retry counts and the account's failure-event count in the prior 15 minutes,
including the current event if it is a failed login. Features exclude labels,
scenario names, identities, and future events.

Four independent generator seeds provide 4,000 training events, including
391 positives. Cross-validation holds out an entire seed per fold.
Logistic Regression and Random Forest use balanced class weights. XGBoost
weights positives 9:1 based on the generator's nominal 10% positive rate.
A grid search selects hyperparameters and the final model by mean
cross-validation average precision before evaluation on a fifth seed.

| Candidate | Cross-validation average precision |
| --- | ---: |
| Logistic Regression | 0.855 |
| Random Forest | 0.838 |
| XGBoost | 0.837 |

At the fixed 0.50 threshold, the selected Logistic Regression model detected
192 of 192 suspicious examples and flagged 156 of 1,808 routine examples on
the held-out synthetic set. Precision was 55.2%, recall 100%, and F1 71.1%.
Average precision was 0.828 and ROC AUC was 0.978. Scores reflect synthetic
data and class weighting. Operational performance and calibration are unknown.

New and existing authentication reports show the selected model, score,
threshold, and label. Rule-based severity and analyst recommendations still
come from the rule engine. Other event types omit this classification.

## Evaluate hybrid risk and explainability

From `backend`, run `python -m app.evaluate_hybrid`. The evaluator tunes
weights and review thresholds for F1 on 2,000 synthetic events from seed
27182. It then scores a separate 2,000-event stream from seed 16180.
Neither seed trains the underlying models. The combined score uses
10% rule points, 10% Isolation Forest score, and 80% supervised classifier
score, all on a 0–100 scale. The review threshold is 82.

| Strategy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| Rules only | 100.0% | 44.9% | 62.0% |
| ML only | 80.3% | 53.5% | 64.2% |
| Hybrid | 96.2% | 51.0% | 66.7% |

Authentication reports show the point contribution from each signal and
exact two-feature interventional SHAP values for the classifier score.
The SHAP baseline averages a sample of training events. Contributions
explain how the classifier score changes relative to that baseline.
Reports highlight disagreements and scores within five points of the
review threshold. Inputs beyond the observed training range require
analyst review and receive no hybrid score. Other event types use the
rules-only assessment. Existing rule severity and recommendations remain
the basis for the investigation workflow.

## Investigation copilot

Open an investigation to summarize the case, ask about the evidence,
check related activity, or review recommended actions. Related activity
is limited to up to ten same-account events from the previous 30 minutes.
Each question is answered against the current case, and the chat display
is scoped to the open report. Approve or reject a recommendation to record
a persistent analyst decision. Approval records a decision only. No action
is executed.

The default local mode answers common questions using case facts. For
generative answers with Docker Model Runner, enable its localhost TCP
endpoint on port 12434 and pull a supported model such as
`ai/qwen2.5:3B-Q4_K_M`. Set
`SENTINEL_COPILOT_LOCAL_MODEL=ai/qwen2.5:3B-Q4_K_M` in the project root
`.env` or backend process environment. The Docker provider uses a local
OpenAI-compatible endpoint and requires no API key.

For optional hosted generative answers, set `OPENAI_API_KEY` and
`SENTINEL_COPILOT_MODEL` to a Responses API model supporting structured
outputs in the backend environment, then restart the backend. The question,
rule evidence, related event types, and recommended actions are sent to
the configured provider. Use synthetic data only. The provider
receives no stored event descriptions, account identifiers, or IP addresses
from the case context. Provider responses are validated against the case's
evidence and actions. An unavailable or invalid response falls back to
local mode.

From `backend`, run `python -m app.evaluate_copilot` to check five
synthetic cases covering grounded summaries, related events, recommendations,
unsupported questions, and instruction overrides. With the provider
configured, `python -m app.evaluate_copilot --live` runs the same checks
against live responses and exits with an error if any check fails. This
small evaluation checks known facts, citations, actions, and response mode.

The tested local configuration (Qwen 2.5 3B Q4_K_M via Docker Model Runner)
passed all five live scenarios. Four responses were generated by the model,
and the instruction override was handled by the local request guard.
The result is a small synthetic evaluation, with broader answer quality
and operational use still requiring evaluation.

## Security knowledge base and RAG

The copilot can answer reference questions using curated summaries of eight
official MITRE ATT&CK and NIST publications. Each document is split into
short technique or guidance and analyst-review sections, with the original
reference URL stored alongside the text. The dashboard has a MITRE ATT&CK
question shortcut and displays cited passages with clickable source links.

Docker Model Runner provides Nomic Embed Text v1.5 embeddings. Install the
embedding model once:

```bash
docker model pull ai/nomic-embed-text-v1.5:137M-F16
```

SentinelAI creates an ignored SQLite vector index at
`backend/knowledge_vectors.db`. It caches normalized embeddings using a
fingerprint of the corpus and model and searches them with cosine similarity.
Known topics constrain the candidate references. For other queries, only
semantic matches above 0.65 are returned. If embeddings are unavailable,
explicit topic matches remain available with a topic-lookup label.
The copilot uses retrieved material as reference guidance and validates
citation IDs. Investigation records and analyst decisions remain separate
from the reference index.

From `backend`, run `python -m app.evaluate_knowledge --live`. This measures
top-one retrieval accuracy and mean reciprocal rank across nine positive
queries, rejection of two unrelated queries, and citation and answer checks
for three reference questions and one unsupported question.
The corpus is a small, curated prototype rather than a full ATT&CK index.
The tested Nomic and Qwen configuration retrieved the expected top source
for all nine positive queries (top-one accuracy and mean reciprocal rank
both 1.00), returned no sources on both unrelated queries, and passed all
four answer checks. These results apply to the documented synthetic fixtures.

## Live monitoring and dashboard analytics

Select **Start Simulator** on the Security Overview to generate synthetic
telemetry continuously at five-second intervals. Stop the simulator at any
time. It is paused by default, and the synthetic events persist in the
configured database.

Each event submitted through `POST /api/events` is scored on ingestion. The
backend calculates the rule assessment and applicable ML features and scores,
then stores the assessment alongside the event. High or critical rule scores,
hybrid review flags, and out-of-distribution review requirements automatically
create investigations awaiting analyst review. Reopening those events reuses
the saved investigation. Earlier seeded or legacy events have no live-scoring
snapshot and remain manually investigable.

The WebSocket connection at `/ws/events` notifies the dashboard of changes
in stored event and alert counts, investigation status, and simulator state.
The dashboard refreshes its data automatically and reconnects if disconnected.
Use the 6-, 24-, or 72-hour chart to inspect hourly event counts, alerts, and
mean rule risk for scored events. The user behavior table ranks accounts by
alerts and failed attempts. Select an account to filter the event stream.
Search by event ID, account, or IP, filter by event type or automatic alerts,
and choose a page size to browse stored events. Open an investigation and
choose **Export Report (JSON)** to download its report, event, and analyst
decisions.

## Roadmap

The next milestones cover deployment and portfolio preparation.

**Safety:** All identities and events are synthetic. Recommendations never automatically block accounts or IPs.
