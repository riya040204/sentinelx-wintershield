
from typing import Literal
from pydantic import BaseModel, Field


class AgentFinding(BaseModel):
    finding_id: str
    title: str
    description: str

    evidence_ids: list[str] = Field(default_factory=list)

    confidence: float = Field(ge=0, le=1)


class AgentResult(BaseModel):
    incident_id: str

    agent: Literal[
        "cyber_analyst",
        "financial_analyst",
        "graph_analyst"
    ]

    risk_score: int = Field(ge=0, le=100)

    findings: list[AgentFinding] = Field(default_factory=list)

    potentially_exposed_amount: float = Field(default=0, ge=0)

    recommended_actions: list[str] = Field(default_factory=list)


class InvestigationReport(BaseModel):
    incident_id: str

    overall_risk_score: int
    severity: str

    summary: str

    confirmed_observations: list[str]
    potential_attack_pattern: str

    evidence_ids: list[str]

    financial_exposure: float

    recommended_actions: list[str]

    investigation_status: str
