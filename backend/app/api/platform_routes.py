from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.db import Database
from app.demo import initialize_hope_winter_demo
from app.services.orchestrator import Orchestrator

router = APIRouter(prefix="/api/v1", tags=["Platform"])


def get_db() -> Database:
    # Local single-process demo: one SQLite DB file.
    from app.main import db  # lazy import to avoid circular at import time
    return db


def _get_action_or_404(db: Database, action_id: str) -> dict[str, Any]:
    # small helper; DB doesn't expose get_action so scan incident actions is overkill.
    with db.session() as conn:
        row = conn.execute("SELECT * FROM response_actions WHERE action_id=?", (action_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Response action not found")
        return dict(row)


def _decision_error_status(message: str) -> int:
    lowered = message.lower()
    if "stale" in lowered or "outdated" in lowered or "newer investigation" in lowered:
        return 409
    if "not found" in lowered:
        return 404
    return 422


class CreateIncidentRequest(BaseModel):
    incident_id: str
    title: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IngestEventsRequest(BaseModel):
    source: str | None = "manual"
    auto_investigate: bool = True
    events: list[dict[str, Any]] = Field(default_factory=list)


class IngestTransactionsRequest(BaseModel):
    source: str | None = "manual"
    auto_investigate: bool = True
    transactions: list[dict[str, Any]] = Field(default_factory=list)


class RunInvestigationRequest(BaseModel):
    force: bool = False
    trigger: str = "manual"


class ResponseDecisionRequest(BaseModel):
    actor: str = Field(min_length=1)
    reason: str | None = None


@router.post("/demo/hope-winter/initialize")
def initialize_demo():
    """Idempotent synthetic seed; unrelated incidents are left untouched."""
    return initialize_hope_winter_demo(get_db())


@router.post("/incidents")
def create_incident(req: CreateIncidentRequest):
    db = get_db()
    incident = db.upsert_incident(req.incident_id, title=req.title, metadata=req.metadata)
    return {"incident": incident}


@router.get("/incidents")
def list_incidents():
    db = get_db()
    incidents = db.list_incidents()
    out = []
    for inc in incidents:
        out.append({**inc, "counts": db.counts(inc["incident_id"])})
    return {"incidents": out}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    db = get_db()
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "incident": inc,
        "counts": db.counts(incident_id),
        "latest_investigation": db.latest_investigation(incident_id),
    }


@router.post("/incidents/{incident_id}/events")
def ingest_events(incident_id: str, req: IngestEventsRequest):
    db = get_db()
    orch = Orchestrator(db)
    try:
        result = orch.ingest_events(incident_id, req.events, source=req.source, auto_investigate=req.auto_investigate)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/incidents/{incident_id}/transactions")
def ingest_transactions(incident_id: str, req: IngestTransactionsRequest):
    db = get_db()
    orch = Orchestrator(db)
    try:
        result = orch.ingest_transactions(incident_id, req.transactions, source=req.source, auto_investigate=req.auto_investigate)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/incidents/{incident_id}/events")
def list_events(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "events": db.get_security_events(incident_id)}


@router.get("/incidents/{incident_id}/transactions")
def list_transactions(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "transactions": db.get_financial_transactions(incident_id)}


@router.post("/incidents/{incident_id}/investigate")
def run_investigation(incident_id: str, req: RunInvestigationRequest):
    db = get_db()
    orch = Orchestrator(db)
    try:
        return {"incident_id": incident_id, **orch.maybe_run_investigation(incident_id, trigger=req.trigger, force=req.force)}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/incidents/{incident_id}/investigations")
def list_investigations(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "investigations": db.list_investigations(incident_id)}


@router.get("/incidents/{incident_id}/investigations/latest")
def latest_investigation(incident_id: str, status: str | None = Query(default=None)):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    inv = db.latest_investigation(incident_id, status=status)
    if not inv:
        raise HTTPException(status_code=404, detail="No investigation found")
    return {"investigation": inv}


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: str):
    db = get_db()
    inv = db.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    actions = db.list_response_actions(inv["incident_id"])
    # only actions for this investigation
    actions = [a for a in actions if a["investigation_id"] == investigation_id]
    return {"investigation": inv, "response_actions": actions}


@router.get("/incidents/{incident_id}/evidence")
def get_evidence(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "evidence": db.get_evidence(incident_id)}


@router.get("/incidents/{incident_id}/response-actions")
def list_response_actions(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "response_actions": db.list_response_actions(incident_id)}


@router.post("/response-actions/{action_id}/approve")
def approve_action(action_id: str, req: ResponseDecisionRequest):
    db = get_db()
    try:
        # Current-state validation is atomic inside decide_response_action().
        action = db.decide_response_action(action_id, "approved", actor=req.actor, reason=req.reason)
        return {"action": action}
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=_decision_error_status(msg), detail=msg)


@router.post("/response-actions/{action_id}/reject")
def reject_action(action_id: str, req: ResponseDecisionRequest):
    db = get_db()
    try:
        action = db.decide_response_action(action_id, "rejected", actor=req.actor, reason=req.reason)
        return {"action": action}
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=_decision_error_status(msg), detail=msg)


@router.get("/incidents/{incident_id}/audit")
def get_audit_log(incident_id: str):
    db = get_db()
    if not db.get_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, "audit_log": db.list_audit_log(incident_id)}
