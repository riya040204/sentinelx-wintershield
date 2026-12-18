# SENTINELX WinterShield — Agent 3: Graph Intelligence Analyst

Self-contained graph intelligence module for the SENTINELX prototype.

## Capabilities
- NetworkX graph of USER, DEVICE, IP_ADDRESS, CLOUD_RESOURCE and TRANSACTION entities.
- Evidence-preserving relationships created only from entities co-recorded in an event.
- Shared IP and shared device detection.
- Connected suspicious-account cluster detection.
- Structured findings with source event IDs for Agent 4.
- FastAPI endpoints and a React Flow visualization component.
- Synthetic sample data and pytest tests.

**Safety/interpretation:** Shared infrastructure is an investigative lead, not proof of fraud. The coordination indicator is a heuristic triage label, not a probability or verdict. No real accounts or payments are acted upon.

## Run on Windows
```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open `http://127.0.0.1:8000/docs`.

## Endpoints
- `GET /health`
- `GET /api/graph/{incident_id}`
- `GET /api/graph/{incident_id}/connections`
- `GET /api/graph/{incident_id}/clusters`
- `GET /api/graph/{incident_id}/analysis`
- `POST /api/graph/rebuild`

## Tests
```powershell
pytest -q
```

## React integration
Install in the team's frontend:
```bash
npm install reactflow
```
Import `frontend/GraphVisualization.jsx` and use:
```jsx
<GraphVisualization incidentId="SX-001" apiBaseUrl="http://127.0.0.1:8000" />
```

## Main repository integration
This package runs independently using its included sample data. Before merging into the team's main backend:
1. Confirm the team's actual event schema and package layout.
2. Copy/merge `app/graph`, `app/models`, `app/services`, and `app/api/graph_routes.py`.
3. Include the router in the main FastAPI app:
```python
from app.api.graph_routes import router as graph_router
app.include_router(graph_router)
```
4. Replace sample-data loading in `app/services/graph_service.py` with the team's database/repository adapter.
5. Ensure original event IDs are retained for all edges and findings.

This package has not been deployed to AWS or tested against the team's private repository/backend. All included data is fictional synthetic demo data. Use the team's agreed API contract when integrating.
