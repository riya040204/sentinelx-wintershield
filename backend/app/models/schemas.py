from typing import Optional
from pydantic import BaseModel, Field

class EventRecord(BaseModel):
    event_id: str
    incident_id: str
    event_type: str
    timestamp: Optional[str] = None
    user_id: Optional[str] = None
    device_id: Optional[str] = None
    ip_address: Optional[str] = None
    cloud_resource_id: Optional[str] = None
    transaction_id: Optional[str] = None
    recipient_id: Optional[str] = None
    suspicious: bool = False
    metadata: dict = Field(default_factory=dict)

class RebuildRequest(BaseModel):
    events: list[EventRecord]
