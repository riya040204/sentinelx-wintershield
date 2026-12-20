from fastapi import APIRouter, HTTPException

from app.services.automated_investigation import (
    AutomatedInvestigationService,
)

router = APIRouter(
    prefix="/api/v1/automated-investigations",
    tags=["Automated Investigations"],
)


@router.post("/{incident_id}")
def run_automated_investigation(incident_id: str):
    try:
        service = AutomatedInvestigationService()
        return service.investigate(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))