
from app.agents.schemas import AgentResult, AgentFinding
from app.models.evidence import EvidenceRecord
from app.services.investigation_service import InvestigationService


def make_result(agent, score, amount=0):
    return AgentResult(
        incident_id="SX-001",
        agent=agent,
        risk_score=score,
        findings=[
            AgentFinding(
                finding_id=f"{agent}-F1",
                title="Suspicious activity",
                description="Synthetic test anomaly detected",
                evidence_ids=["EV-001"],
                confidence=0.95,
            )
        ],
        potentially_exposed_amount=amount,
        recommended_actions=["Request analyst review"],
    )


def make_evidence():
    return EvidenceRecord(
        evidence_id="EV-001",
        incident_id="SX-001",
        source="cyber",
        event_type="suspicious_login",
        description="Synthetic suspicious login event",
        synthetic=True,
    )


def test_investigation_service_combines_agent_results():
    service = InvestigationService()
    service.add_evidence(make_evidence())

    results = [
        make_result("cyber_analyst", 90),
        make_result("financial_analyst", 90, 12500),
        make_result("graph_analyst", 90),
    ]

    report = service.run_investigation(
        incident_id="SX-001",
        agent_results=results,
    )

    assert report.overall_risk_score == 90
    assert report.severity == "CRITICAL"
    assert report.financial_exposure == 12500
    assert len(report.confirmed_observations) == 3


def test_investigation_rejects_unknown_evidence():
    service = InvestigationService()

    results = [
        make_result("cyber_analyst", 90),
        make_result("financial_analyst", 90, 12500),
        make_result("graph_analyst", 90),
    ]

    try:
        service.run_investigation(
            incident_id="SX-001",
            agent_results=results,
        )
        assert False, "Expected evidence validation error"
    except ValueError as exc:
        assert "Evidence validation failed" in str(exc)
