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
    donor_id: Optional[str] = None
    campaign_id: Optional[str] = None
    amount: Optional[float] = None
    currency: Optional[str] = None
    status: Optional[str] = None
    suspicious: bool = False
    source: Optional[str] = None
    metadata: dict = Field(default_factory=dict)

class RebuildRequest(BaseModel):
    events: list[EventRecord] = Field(default_factory=list)
    transactions: list[dict] = Field(default_factory=list)
