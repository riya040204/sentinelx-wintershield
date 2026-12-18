
import pytest

from app.agents.schemas import AgentResult, AgentFinding
from app.agents.lead_investigator import LeadInvestigator


def make_result(agent, score, amount=0):
    return AgentResult(
        incident_id="SX-001",
        agent=agent,
        risk_score=score,
        findings=[
            AgentFinding(
                finding_id=f"{agent}-F1",
                title="Suspicious activity detected",
                description="Anomaly detected in synthetic test data",
                evidence_ids=["EV-001"],
                confidence=0.95
            )
        ],
        potentially_exposed_amount=amount,
        recommended_actions=["Request analyst review"]
    )


def test_successful_investigation():

    investigator = LeadInvestigator()

    results = [
        make_result("cyber_analyst", 90),
        make_result("financial_analyst", 90, 12500),
        make_result("graph_analyst", 90)
    ]

    report = investigator.investigate(
        incident_id="SX-001",
        agent_results=results,
        valid_evidence_ids={"EV-001"}
    )

    assert report.overall_risk_score == 90
    assert report.severity == "CRITICAL"
    assert report.financial_exposure == 12500
    assert len(report.confirmed_observations) == 3


def test_invalid_evidence_is_rejected():

    investigator = LeadInvestigator()

    results = [
        make_result("cyber_analyst", 90),
        make_result("financial_analyst", 85),
        make_result("graph_analyst", 95)
    ]

    report = investigator.investigate(
        incident_id="SX-001",
        agent_results=results,
        valid_evidence_ids=set()
    )

    assert report.confirmed_observations == []
    assert report.evidence_ids == []


def test_missing_agent_is_rejected():

    investigator = LeadInvestigator()

    results = [
        make_result("cyber_analyst", 90),
        make_result("financial_analyst", 85)
    ]

    try:
        investigator.investigate(
            incident_id="SX-001",
            agent_results=results,
            valid_evidence_ids={"EV-001"}
        )
        assert False, "Expected ValueError"
    except ValueError:
        assert True


def test_duplicate_agent_is_rejected():
    investigator = LeadInvestigator()

    results = [
        make_result("cyber_analyst", 90),
        make_result("cyber_analyst", 80),
        make_result("financial_analyst", 90, 12500),
        make_result("graph_analyst", 90),
    ]

    with pytest.raises(ValueError, match="Duplicate"):
        investigator.investigate(
            incident_id="SX-001",
            agent_results=results,
            valid_evidence_ids={"EV-001"},
        )


def test_non_financial_agent_cannot_report_exposure():
    investigator = LeadInvestigator()

    results = [
        make_result("cyber_analyst", 90, 50000),
        make_result("financial_analyst", 90, 12500),
        make_result("graph_analyst", 90),
    ]

    with pytest.raises(ValueError, match="financial exposure"):
        investigator.investigate(
            incident_id="SX-001",
            agent_results=results,
            valid_evidence_ids={"EV-001"},
        )

