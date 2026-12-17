
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.agents.schemas import AgentResult, InvestigationReport
from app.services.investigation_service import InvestigationService

router = APIRouter(prefix="/api/v1/investigations", tags=["Investigations"])

service = InvestigationService()


class InvestigationRequest(BaseModel):
    incident_id: str
    agent_results: list[AgentResult]
    valid_evidence_ids: set[str] = Field(default_factory=set)


@router.post("/{incident_id}", response_model=InvestigationReport)
def create_investigation(
    incident_id: str,
    request: InvestigationRequest,
):
    if incident_id != request.incident_id:
        raise HTTPException(
            status_code=400,
            detail="Incident ID mismatch",
        )

    try:
        return service.run_investigation(
            incident_id=request.incident_id,
            agent_results=request.agent_results,
            valid_evidence_ids=request.valid_evidence_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
