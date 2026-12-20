
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.agents.schemas import AgentResult, InvestigationReport
from app.models.evidence import EvidenceRecord
from app.services.investigation_service import InvestigationService

router = APIRouter(
    prefix="/api/v1/investigations",
    tags=["Investigations"]
)


class InvestigationRequest(BaseModel):
    incident_id: str
    agent_results: list[AgentResult]
    evidence_records: list[EvidenceRecord] = Field(default_factory=list)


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

    # Use a fresh registry for each request to prevent
    # evidence from leaking between investigations.
    service = InvestigationService()

    try:
        for record in request.evidence_records:
            service.add_evidence(record)

        return service.run_investigation(
            incident_id=request.incident_id,
            agent_results=request.agent_results,
        )

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
