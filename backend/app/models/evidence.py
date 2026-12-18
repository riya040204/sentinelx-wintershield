
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field


class EvidenceRecord(BaseModel):
    evidence_id: str
    incident_id: str
    source: Literal[
        "cyber",
        "financial",
        "graph",
        "system"
    ]
    event_type: str
    description: str
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    synthetic: bool = True
    metadata: dict = Field(default_factory=dict)
