
from app.agents.schemas import AgentResult, InvestigationReport
from app.agents.lead_investigator import LeadInvestigator


class InvestigationService:
    """Coordinates specialist results and produces a final report."""

    def __init__(self):
        self.lead_investigator = LeadInvestigator()

    def run_investigation(
        self,
        incident_id: str,
        agent_results: list[AgentResult],
        valid_evidence_ids: set[str],
    ) -> InvestigationReport:
        """
        Validate and combine results from the three specialist agents.
        """

        return self.lead_investigator.investigate(
            incident_id=incident_id,
            agent_results=agent_results,
            valid_evidence_ids=valid_evidence_ids,
        )
