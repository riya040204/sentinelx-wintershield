# SENTINELX WinterShield

Local hackathon prototype for cyber-financial threat intelligence around winter-relief fundraising campaigns. Four deterministic agents (Cyber Threat Analyst, Financial Fraud Analyst, Graph Intelligence Analyst, Lead Investigator) turn ingested security events and transactions into an evidence-backed report and analyst-approved, **simulated** response actions.

> **Safety:** no real payment holds, account blocks, or AWS changes are ever performed. Financial figures describe **potentially exposed funds pending review**, not confirmed loss. All amounts carry an explicit currency.

## Current status

- Active development branch: `integration/automation-completion` (work is uncommitted)
- Backend: FastAPI (`backend/app`), SQLite persistence (`data/sentinelx.db`)
- Frontend: React 19 + TypeScript + Vite + React Flow (`frontend/src`)
- Demo: reproducible synthetic HopeWinter seed through the real backend pipeline
- Verification: 82 backend tests, production build, 1 full Playwright E2E workflow

## Architecture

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

Open <http://127.0.0.1:5173>, then click **Initialize HopeWinter Demo** (or call the API below). Health check: <http://127.0.0.1:8000/health>.

## HopeWinter demo

```bash
curl -X POST http://127.0.0.1:8000/api/v1/demo/hope-winter/initialize
```

The endpoint is idempotent and non-destructive: it only upserts incident `HOPEWINTER-001`, leaves other incidents untouched, creates 7 synthetic events and 4 USD transactions, runs the real four-agent pipeline, and auto-approves one synthetic action as `analyst.demo`. All other actions remain pending for the UI approval/rejection and stale-data tests.

Expected demo result: `HIGH` severity, risk score `72`, potentially exposed `1200.0 USD`, findings from all four agents, 6 response actions (1 approved / 5 pending). Sample events are explicit synthetic data; funds are not confirmed loss.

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

Playwright starts an isolated backend on a dedicated DB (`frontend/e2e-data/sentinelx-e2e.db`) and the Vite dev server, then verifies the full workflow: demo init, agent reports, graph rendering, evidence inspection, simulated approve/reject, stale-data protection, reinvestigation, and form-driven automation. If a machine blocks the freshly downloaded browser, set `SENTINELX_BROWSER_PATH` to an approved Chromium executable; the config auto-detects a runnable installed browser otherwise.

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

This is intentionally local and single-process. Before any AWS/production use:

- Replace SQLite with a managed transactional database and an atomic work queue/lease (the current `BEGIN IMMEDIATE` + revision design is the local analogue).
- Move secrets and configuration to a managed secret store; add IAM-scoped roles and network isolation.
- Add authentication, RBAC, and a tamper-evident audit store before allowing any real response actions.
- Replace simulated approvals with a separately authorized execution service that enforces idempotency and dry-run approvals.
- Add durable object storage for evidence, retention policies, monitoring/alerting, and load testing.
- Revalidate agent thresholds and currency handling against real campaign data; the demo figures are synthetic.
