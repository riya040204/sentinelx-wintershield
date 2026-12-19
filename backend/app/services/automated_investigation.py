import json
from pathlib import Path

from app.agents.schemas import AgentFinding, AgentResult
from app.agents.cyber_threat_agent import CyberThreatAnalyst
from app.agents.lead_investigator import LeadInvestigator
from app.models.evidence import EvidenceRecord
from app.services.evidence_registry import EvidenceRegistry
from app.services.graph_service import incident_analysis

# Support both `python -m uvicorn app.main:app` run from backend/ and
# `from backend...` imports used by tests/tooling.
try:
    from agents.financial_fraud_agent import FinancialFraudAgent
except ModuleNotFoundError:  # pragma: no cover - import-path fallback
    from backend.agents.financial_fraud_agent import FinancialFraudAgent


DATA_DIR = Path(__file__).resolve().parents[2] / "data"


def load_json(filename):
    with (DATA_DIR / filename).open(encoding="utf-8-sig") as file:
        return json.load(file)


class AutomatedInvestigationService:

    def __init__(self):
        self.cyber_agent = CyberThreatAnalyst()
        self.financial_agent = FinancialFraudAgent()
        self.lead_investigator = LeadInvestigator()
        self.registry = EvidenceRegistry()

    def investigate(self, incident_id: str):

        events = [
            event for event in load_json("sample_events.json")
            if event["incident_id"] == incident_id
        ]

        if not events:
            raise ValueError("Incident not found in sample events.")

        transactions = load_json("sample_transactions.json")

        evidence_records = []

        # Register cyber and graph evidence.
        for event in events:
            evidence_records.append(
                EvidenceRecord(
                    evidence_id=event["event_id"],
                    incident_id=incident_id,
                    source="graph",
                    event_type=event["event_type"],
                    description=f"Synthetic event: {event['event_type']}",
                    metadata=event.get("metadata", {}),
                )
            )

        # Register financial transaction evidence.
        for transaction in transactions:
            evidence_records.append(
                EvidenceRecord(
                    evidence_id=f"FIN-{transaction['transaction_id']}",
                    incident_id=incident_id,
                    source="financial",
                    event_type=transaction["type"],
                    description=(
                        f"{transaction['type']} transaction "
                        f"of {transaction['amount']} "
                    ),
                    metadata=transaction,
                )
            )

        for record in evidence_records:
            self.registry.add(record)

        # AGENT 1: Cyber Threat Analyst.
        cyber_output = self.cyber_agent.analyze_events(
            events=events,
            incident_id=incident_id,
        )

        cyber_result = AgentResult(
            incident_id=incident_id,
            agent="cyber_analyst",
            risk_score=cyber_output["risk_score"],
            findings=[
                AgentFinding(
                    finding_id=f["finding_id"],
                    title=f["title"],
                    description=f["description"],
                    evidence_ids=f["evidence_ids"],
                    confidence=f["confidence"],
                )
                for f in cyber_output["findings"]
            ],
            recommended_actions=cyber_output["recommended_actions"],
        )

        # AGENT 2: Financial Fraud Analyst.
        financial_output = self.financial_agent.analyze_transactions(
            transactions
        )

        financial_result = AgentResult(
            incident_id=incident_id,
            agent="financial_analyst",
            risk_score=financial_output["risk_score"],
            potentially_exposed_amount=financial_output["summary"][
                "potentially_exposed_funds"
            ],
            findings=[
                AgentFinding(
                    finding_id=f"FIN-F{i + 1}",
                    title=f["type"],
                    description=f["description"],
                    evidence_ids=[
                        f"FIN-{transaction_id}"
                        for transaction_id in f["transaction_ids"]
                    ],
                    confidence=0.90 if f["risk_level"] == "HIGH" else 0.75,
                )
                for i, f in enumerate(financial_output["findings"])
            ],
            recommended_actions=[
                "Review flagged donations and pending payouts.",
                "Hold suspicious payouts for analyst approval.",
            ],
        )

        # AGENT 3: Graph Intelligence Analyst.
        graph_output = incident_analysis(incident_id)

        graph_score = {
            "HIGH": 85,
            "MEDIUM": 60,
            "LOW": 25,
        }.get(graph_output["coordination_indicator"], 25)

        graph_result = AgentResult(
            incident_id=incident_id,
            agent="graph_analyst",
            risk_score=graph_score,
            findings=[
                AgentFinding(
                    finding_id=f"GRAPH-F{i + 1}",
                    title=f["finding_type"],
                    description=f["description"],
                    evidence_ids=f["evidence_event_ids"],
                    confidence=0.90,
                )
                for i, f in enumerate(graph_output["findings"])
            ],
            recommended_actions=[
                graph_output["recommendation"],
            ],
        )

        agent_results = [
            cyber_result,
            financial_result,
            graph_result,
        ]

        # Validate all evidence references.
        referenced_ids = {
            evidence_id
            for result in agent_results
            for finding in result.findings
            for evidence_id in finding.evidence_ids
        }

        if not self.registry.validate(referenced_ids, incident_id):
            raise ValueError("Evidence validation failed.")

        # AGENT 4: Lead Investigator.
        report = self.lead_investigator.investigate(
            incident_id=incident_id,
            agent_results=agent_results,
            valid_evidence_ids=referenced_ids,
        )

        return {
            "report": report.model_dump(),
            "specialist_results": {
                "cyber": cyber_output,
                "financial": financial_output,
                "graph": graph_output,
            },
            "evidence_count": len(evidence_records),
        }
