# SENTINELX WinterShield

A winter relief coordinator needs to confirm a supplier before the first blanket distribution. Which payment needs review, what does that amount buy at the planned prices, and what evidence supports the decision?

WinterShield connects a distribution plan to four deterministic investigation agents. Coordinators can review flagged donations and payouts, compare purchasing power, and send a recommendation through a simulated analyst decision. This prototype is for fictional records on a trusted local machine. Never enter personal information or real financial data.

![HopeWinter distribution plan and flagged transactions](docs/relief-center.png)

[Submission writeup and 2:40 demo](docs/winter-submission.md) · [AWS validation, S3 safeguards and verification](docs/evidence-vault.md)

## Try the coordinator workflow

1. Start the API and frontend below. Choose **Load HopeWinter demo**. For a clean recording, point `SENTINELX_DB_PATH` at a fresh SQLite file before starting FastAPI. Reopening an old case preserves existing edits, evidence and decisions.
2. In **Command Center**, check the dates and planned quantities. **Edit plan** changes the organization's campaign, ID, budget, currency, intended headcount and up to four distinct supply categories. Use the campaign ID present on the transactions. Each incident has one plan.
3. Compare the pending USD 1,200 payout with the fictional estimates. At USD 20 per blanket, the same amount could buy 60 blankets. Alternatively, it could buy 40 clothing units at USD 30 or 80 food kits at USD 15. Never add these alternatives. Exposure is under review. No loss, missed delivery or beneficiary outcome has been established.
4. Verify the payee against the invoice and check the supplier cutoff. Open **Investigation Center**, **Attack Graph** and **Evidence & Audit** to examine the reasoning. Use **Response Center** to record an analyst decision. All responses are simulated. Loading the case does not approve an action.
5. Open **Evidence vault** and archive and retrieve the synthetic snapshot before adding records. AWS Powertools runs locally on both operations. SQLite is the default. The optional S3 adapter has only been stub-tested.

Whole-unit estimates use decimal division rounded down. Planned spend is the sum of quantity times estimated price. The app warns about overspending. It withholds equivalents for stale or unfinished runs, missing estimates, or mismatched campaign IDs or currencies. It does no currency conversion. Intended headcount is a planning input.

## Cloud Deployment

SENTINELX WinterShield has been deployed on an Amazon EC2 instance for demonstration and evaluation.
**Hosting:** Amazon Elastic Compute Cloud (EC2)  
**Deployment URL:** http://15.207.89.88/

The EC2 instance hosts the application components. The project uses a local SQLite database for its demonstration workflow. The optional Amazon S3 evidence-storage adapter is separate and has not been verified against a live S3 deployment.

This is a hackathon prototype using synthetic records and simulated analyst decisions. It is not intended for processing real donations, personal information, or financial transactions.

## Architecture

```mermaid
flowchart TD
    UI[Coordinator and analyst in React] --> API[FastAPI]
    API --> DB[(SQLite plans, incidents and audit)]
    DB --> O[Revision-aware orchestrator]
    O --> C[Cyber Threat Analyst]
    O --> F[Financial Fraud Analyst]
    O --> G[Graph Intelligence Analyst]
    C --> L[Lead Investigator]
    F --> L
    G --> L
    L --> R[Report and evidence]
    R --> I[Campaign and currency checks]
    DB --> I
    I --> P[Purchasing equivalents and review queue]
    P --> UI
    UI --> D[Explicit simulated decision]
    D --> DB
    R --> V[Synthetic allowlist and AWS Powertools validation]
    I --> V
    V <--> S[(SQLite snapshot)]
    V <-. optional Boto3 .-> B[(Private Amazon S3)]
```

The archive index and integrity digest stay in SQLite in both modes. The storage adapter never executes response recommendations.

### Relief endpoints

Under `/api/v1/incidents/{incident_id}`, GET and PUT `/relief` read and update the plan and calculated assessment. POST `/archive` exports a snapshot and GET `/archive` retrieves the last snapshot for the active storage mode. See FastAPI `/docs` for the plan schema.

### Persistence and automation

- One local SQLite database, overridable with `SENTINELX_DB_PATH`.
- Incidents own incident-scoped `security_events` and `financial_transactions`; both are required before a four-agent investigation runs.
- Writes use `BEGIN IMMEDIATE`; `incidents.source_revision` and `investigation_needed` track new data.
- Runs claim a consistent snapshot atomically; duplicate snapshots are skipped; failed/incomplete runs are retried.
- New records arriving during an active run are processed by a follow-up investigation.
- Source changes mark existing reports `is_stale` and block approval/rejection of their response actions.
- The legacy `POST /api/v1/automated-investigations/{incident_id}` remains sample-backed for backward compatibility.

### Graph Intelligence

- Graph nodes/edges are built from persisted incident records; each edge carries evidence IDs and timestamps.
- Sample fallback is disabled by default; enable only with `SENTINELX_GRAPH_ALLOW_SAMPLE_FALLBACK=1`.
- Relationships include shared IP/device, shared campaign/recipient, donors, payouts, and suspicious clusters. Cross-incident data is never mixed.

### Agent contracts

- Agent detection logic and `AgentResult` / `InvestigationReport` schemas are preserved.
- The orchestrator only adds an explicit currency and the “not confirmed loss” caveat to Agent 2’s exposure output; it does not recompute fraud findings.

## Prerequisites

- Python 3.11+
- Node.js 20+ and npm
- Playwright Chromium (for E2E only)

## Setup

```bash
# Python environment (repo root)
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS/Linux
# source .venv/bin/activate
pip install -r backend/requirements.txt

# Frontend
cd frontend
npm install
npx playwright install chromium
```

## Run locally

Backend (from `backend/` so `app.*` imports resolve):

```bash
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

Frontend (separate terminal, from `frontend/`):

```bash
cd frontend
npm run dev
```

Open <http://127.0.0.1:5173>, then click **Load HopeWinter demo** (or call the API below). Health check: <http://127.0.0.1:8000/health>.

## HopeWinter demo

```bash
curl -X POST http://127.0.0.1:8000/api/v1/demo/hope-winter/initialize
```

The endpoint is idempotent and non-destructive: it only upserts incident `HOPEWINTER-001`, leaves other incidents untouched, creates 7 synthetic events and 4 USD transactions, runs the real four-agent pipeline, and leaves all new actions pending until analyst review.

Expected demo result: `HIGH` severity, risk score `72`, potentially exposed `1200.0 USD`, findings from all four agents, 6 response actions (6 pending on a new database). Sample events are explicit synthetic data; funds are not confirmed loss.

## Frontend views

Command Center, Security Events, Financial Monitoring, Interactive Attack Graph, Incidents, Investigation Center, Response Center, Evidence & Audit. Forms ingest real events/transactions and trigger automation; stale/loading/error/empty states are visible.

## Tests

Backend (from repo root):

```bash
python -m pytest backend/tests -q
```

Frontend build:

```bash
cd frontend
npm run build
```

End-to-end browser workflow (from `frontend/`):

```bash
# Windows PowerShell — point Playwright at the environment's Python if no repo .venv exists
$env:SENTINELX_PYTHON = "C:\path\to\python.exe"
npm run test:e2e
```

Playwright starts an isolated backend on a dedicated DB (`frontend/e2e-data/sentinelx-e2e-<timestamp>.db on port 18000`) and the Vite dev server, then verifies the full workflow: demo init, agent reports, graph rendering, evidence inspection, simulated approve/reject, stale-data protection, reinvestigation, and form-driven automation. If a machine blocks the freshly downloaded browser, set `SENTINELX_BROWSER_PATH` to an approved Chromium executable; the config auto-detects a runnable installed browser otherwise.

## API endpoints

Platform (`/api/v1`):

- `POST /demo/hope-winter/initialize`
- `POST /incidents`, `GET /incidents`, `GET /incidents/{incident_id}`
- `POST /incidents/{incident_id}/events`, `GET /incidents/{incident_id}/events`
- `POST /incidents/{incident_id}/transactions`, `GET /incidents/{incident_id}/transactions`
- `POST /incidents/{incident_id}/investigate`
- `GET /incidents/{incident_id}/investigations`, `GET /incidents/{incident_id}/investigations/latest`, `GET /investigations/{investigation_id}`
- `GET /incidents/{incident_id}/evidence`, `GET /incidents/{incident_id}/audit`
- `GET /incidents/{incident_id}/response-actions`
- `POST /response-actions/{action_id}/approve`, `POST /response-actions/{action_id}/reject`

Graph (`/api/graph`):

- `GET /{incident_id}`, `GET /{incident_id}/connections`, `GET /{incident_id}/clusters`, `GET /{incident_id}/analysis`, `POST /rebuild`

Legacy:

- `POST /api/v1/investigations/{incident_id}` (explicit agent results)
- `POST /api/v1/automated-investigations/{incident_id}` (sample-backed)

## Limitations and AWS migration requirements

This is intentionally local and single-process. Before production use:

- Replace SQLite with a managed transactional database and an atomic work queue/lease (the current `BEGIN IMMEDIATE` + revision design is the local analogue).
- Move secrets and configuration to a managed secret store; add IAM-scoped roles and network isolation.
- Add authentication, RBAC, and a tamper-evident audit store before allowing any real response actions.
- Replace simulated approvals with a separately authorized execution service that enforces idempotency and dry-run approvals.
- Verify cloud storage with authorization and add operational controls for evidence, retention policies, monitoring/alerting, and load testing.
- Revalidate agent thresholds and currency handling against real campaign data; the demo figures are synthetic.
