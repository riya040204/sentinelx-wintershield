
from app.agents.schemas import (
    AgentResult,
    InvestigationReport
)


class LeadInvestigator:

    WEIGHTS = {
        "cyber_analyst": 0.30,
        "financial_analyst": 0.30,
        "graph_analyst": 0.40
    }

    def investigate(
        self,
        incident_id: str,
        agent_results: list[AgentResult],
        valid_evidence_ids: set[str]
    ) -> InvestigationReport:

        # Validate all specialist agents are present
        required_agents = set(self.WEIGHTS.keys())

        received_agents = {
            result.agent for result in agent_results
        }

        if received_agents != required_agents:
            raise ValueError(
                "All three specialist agent results are required"
            )

        # Validate incident consistency
        if any(
            result.incident_id != incident_id
            for result in agent_results
        ):
            raise ValueError("Incident ID mismatch")

        # Calculate combined risk
        overall_score = sum(
            result.risk_score * self.WEIGHTS[result.agent]
            for result in agent_results
        )

        overall_score = round(overall_score)

        # Collect validated findings
        observations = []
        evidence_ids = set()

        for result in agent_results:
            for finding in result.findings:

                if not finding.evidence_ids:
                    continue

                if not set(finding.evidence_ids).issubset(
                    valid_evidence_ids
                ):
                    continue

                observations.append(
                    f"[{result.agent}] {finding.title}: "
                    f"{finding.description}"
                )

                evidence_ids.update(finding.evidence_ids)

        # Determine severity
        if overall_score >= 80:
            severity = "CRITICAL"
        elif overall_score >= 60:
            severity = "HIGH"
        elif overall_score >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Financial exposure from financial agent only
        financial_exposure = max(
            (
                result.potentially_exposed_amount
                for result in agent_results
                if result.agent == "financial_analyst"
            ),
            default=0
        )

        # Combine recommended actions
        recommendations = []

        for result in agent_results:
            recommendations.extend(
                result.recommended_actions
            )

        recommendations = list(dict.fromkeys(recommendations))

        # Generate investigation summary
        if overall_score >= 60 and observations:
            summary = (
                "Multiple security intelligence signals indicate "
                "a potentially coordinated incident requiring "
                "immediate analyst review."
            )
        elif observations:
            summary = (
                "Suspicious activity has been identified. "
                "Further investigation is recommended."
            )
        else:
            summary = (
                "Insufficient validated evidence for a "
                "reliable incident assessment."
            )

        return InvestigationReport(
            incident_id=incident_id,
            overall_risk_score=overall_score,
            severity=severity,
            summary=summary,
            confirmed_observations=observations,
            potential_attack_pattern=(
                "Potential cross-domain account and financial "
                "activity correlation."
            ),
            evidence_ids=sorted(evidence_ids),
            financial_exposure=financial_exposure,
            recommended_actions=recommendations,
            investigation_status="COMPLETED"
        )
