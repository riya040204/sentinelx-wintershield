
from app.agents.schemas import AgentResult, InvestigationReport
from app.agents.lead_investigator import LeadInvestigator
from app.models.evidence import EvidenceRecord
from app.services.evidence_registry import EvidenceRegistry


class InvestigationService:
    """Coordinates evidence validation and specialist investigations."""

    def __init__(self):
        self.lead_investigator = LeadInvestigator()
        self.evidence_registry = EvidenceRegistry()

    def add_evidence(self, record: EvidenceRecord) -> None:
        """Store an evidence record for future investigations."""
        self.evidence_registry.add(record)

    def run_investigation(
        self,
        incident_id: str,
        agent_results: list[AgentResult],
    ) -> InvestigationReport:
        """Validate stored evidence and generate an investigation report."""

        referenced_ids = {
            evidence_id
            for result in agent_results
            for finding in result.findings
            for evidence_id in finding.evidence_ids
        }

        if not self.evidence_registry.validate(
            referenced_ids,
            incident_id,
        ):
            raise ValueError(
                "Evidence validation failed: unknown evidence "
                "or incident mismatch"
            )

        return self.lead_investigator.investigate(
            incident_id=incident_id,
            agent_results=agent_results,
            valid_evidence_ids=referenced_ids,
        )
