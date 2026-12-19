"""DB-backed investigation orchestration.

This keeps the existing agent logic intact and adds:
- incident-scoped snapshot loading
- evidence registration/validation
- investigation status tracking
- duplicate-snapshot detection
- persisted reports and advisory response actions
"""
from __future__ import annotations

from typing import Any

from app.agents.cyber_threat_agent import CyberThreatAnalyst
from app.agents.lead_investigator import LeadInvestigator
from app.agents.schemas import AgentFinding, AgentResult
from app.db import Database
from app.services.evidence_registry import EvidenceRegistry
from app.services.graph_service import incident_analysis

try:
    from agents.financial_fraud_agent import FinancialFraudAgent
except ModuleNotFoundError:  # pragma: no cover
    from backend.agents.financial_fraud_agent import FinancialFraudAgent


class Orchestrator:
    def __init__(self, db: Database):
        self.db = db
        self.cyber_agent = CyberThreatAnalyst()
        self.financial_agent = FinancialFraudAgent()
        self.lead_investigator = LeadInvestigator()

    def ensure_incident(self, incident_id: str, title: str | None = None) -> dict[str, Any]:
        return self.db.upsert_incident(incident_id=incident_id, title=title)

    def ingest_events(self, incident_id: str, events: list[dict[str, Any]], source: str | None = None, auto_investigate: bool = True) -> dict[str, Any]:
        self.ensure_incident(incident_id)
        result = self.db.insert_security_events(incident_id, events, source=source)
        investigation = None
        if auto_investigate and result["inserted"] > 0:
            investigation = self.maybe_run_investigation(incident_id, trigger="events_ingested")
        return {"incident_id": incident_id, **result, "investigation": investigation}

    def ingest_transactions(self, incident_id: str, transactions: list[dict[str, Any]], source: str | None = None, auto_investigate: bool = True) -> dict[str, Any]:
        self.ensure_incident(incident_id)
        result = self.db.insert_financial_transactions(incident_id, transactions, source=source)
        investigation = None
        if auto_investigate and result["inserted"] > 0:
            investigation = self.maybe_run_investigation(incident_id, trigger="transactions_ingested")
        return {"incident_id": incident_id, **result, "investigation": investigation}

    def maybe_run_investigation(self, incident_id: str, trigger: str = "manual", force: bool = False) -> dict[str, Any]:
        """Claim a consistent snapshot and run one investigation, then drain queued changes."""
        claim = self.db.claim_investigation(incident_id, trigger=trigger, force=force)
        status = claim["status"]
        if status != "claimed":
            return {k: v for k, v in claim.items() if k not in {"events", "transactions"}}

        investigation = self._run_claim(claim)
        result: dict[str, Any] = {"status": "completed", "investigation": investigation}

        # Records ingested while the run was active are not lost: the source
        # revision changed, so run one follow-up investigation on the new snapshot.
        if self.db.needs_follow_up(incident_id, investigation["investigation_id"]):
            result["status"] = "completed_with_follow_up"
            result["follow_up"] = self.maybe_run_investigation(
                incident_id, trigger="queued_new_data", force=False
            )
        return result

    def run_investigation(self, incident_id: str, trigger: str = "manual", force: bool = False) -> dict[str, Any]:
        """Compatibility wrapper returning an investigation record where available."""
        result = self.maybe_run_investigation(incident_id, trigger=trigger, force=force)
        investigation = result.get("investigation")
        if investigation is None:
            raise ValueError(f"Investigation not started: {result.get('status')}")
        return investigation

    def _run_claim(self, claim: dict[str, Any]) -> dict[str, Any]:
        incident_id = claim["investigation"]["incident_id"]
        inv_id = claim["investigation"]["investigation_id"]
        events = claim["events"]
        transactions = claim["transactions"]

        try:
            report, specialist_results, evidence_count = self._execute_pipeline(
                incident_id, events, transactions
            )

            # Exposure amount remains Agent 2's output; these fields only add
            # the caveat and currency that are required for safe reporting.
            currencies = sorted({
                str(tx["currency"]).upper()
                for tx in transactions
                if tx.get("currency")
            })
            report["financial_exposure_currency"] = ", ".join(currencies) if currencies else "UNSPECIFIED"
            report["financial_exposure_note"] = specialist_results["financial"]["summary"]["exposure_note"]

            # _execute_pipeline marks evidence-poor reports as INCOMPLETE.
            status = "incomplete" if report.get("investigation_status") == "INCOMPLETE" else "completed"
            self.db.complete_investigation(
                inv_id,
                report=report,
                specialist_results=specialist_results,
                status=status,
            )

            if status == "completed":
                for rec in report.get("recommended_actions", []):
                    self.db.create_response_action(
                        investigation_id=inv_id,
                        incident_id=incident_id,
                        recommendation=rec,
                        action_type=self._classify_action(rec),
                        actor="system",
                    )

            completed = self.db.get_investigation(inv_id)
            if completed is None:
                raise RuntimeError("Investigation record missing after completion")
            completed["evidence_count"] = evidence_count
            return completed
        except Exception as exc:
            self.db.fail_investigation(inv_id, str(exc))
            raise

    def _execute_pipeline(self, incident_id: str, events: list[dict[str, Any]], transactions: list[dict[str, Any]]):
        registry = EvidenceRegistry()

        # Register evidence from the incident snapshot.
        evidence_records = []
        for event in events:
            evidence_id = str(event.get("event_id") or event.get("eventID") or event.get("id"))
            evidence_records.append({
                "evidence_id": evidence_id,
                "source": "cyber" if str(event.get("event_type", "")).lower().startswith(("login", "auth", "cloud")) else "graph",
                "event_type": str(event.get("event_type") or event.get("type") or "unknown"),
                "description": f"Security event {evidence_id} ({event.get('event_type', 'unknown')}) for incident {incident_id}",
                "timestamp": event.get("timestamp") or event.get("eventTime"),
                "synthetic": bool(event.get("synthetic", True)),
                "metadata": event.get("metadata", {}) if isinstance(event.get("metadata"), dict) else {},
            })

        for tx in transactions:
            tx_id = str(tx["transaction_id"])
            fin_evidence_id = f"FIN-{tx_id}"
            evidence_records.append({
                "evidence_id": fin_evidence_id,
                "source": "financial",
                "event_type": str(tx.get("type") or "transaction"),
                "description": f"Financial transaction {tx_id} ({tx.get('type')}) amount={tx.get('amount')} for incident {incident_id}",
                "timestamp": tx.get("timestamp"),
                "synthetic": bool(tx.get("synthetic", True)),
                "metadata": tx,
            })

        # Persist evidence records (dedup by incident+evidence_id).
        self.db.upsert_evidence(incident_id, evidence_records)

        # Validate via in-memory registry for the current run.
        for record in evidence_records:
            # EvidenceRecord model is used by registry; avoid pydantic dependency leakage here.
            from app.models.evidence import EvidenceRecord
            try:
                registry.add(EvidenceRecord(
                    evidence_id=record["evidence_id"],
                    incident_id=incident_id,
                    source=record["source"] if record["source"] in {"cyber", "financial", "graph", "system"} else "system",
                    event_type=record["event_type"],
                    description=record["description"],
                    synthetic=record["synthetic"],
                    metadata=record["metadata"],
                ))
            except ValueError:
                # duplicate within same run snapshot - ignore
                pass

        # Agent 1: Cyber
        cyber_output = self.cyber_agent.analyze_events(events=events, incident_id=incident_id)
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
                for f in cyber_output.get("findings", [])
            ],
            recommended_actions=cyber_output.get("recommended_actions", []),
        )

        # Agent 2: Financial (incident snapshot only)
        financial_output = self.financial_agent.analyze_transactions(transactions)
        financial_result = AgentResult(
            incident_id=incident_id,
            agent="financial_analyst",
            risk_score=financial_output["risk_score"],
            potentially_exposed_amount=financial_output["summary"]["potentially_exposed_funds"],
            findings=[
                AgentFinding(
                    finding_id=f"FIN-F{i + 1}",
                    title=f["type"],
                    description=f["description"],
                    evidence_ids=[f"FIN-{tx_id}" for tx_id in f.get("transaction_ids", [])],
                    confidence=0.90 if f.get("risk_level") == "HIGH" else 0.75,
                )
                for i, f in enumerate(financial_output.get("findings", []))
            ],
            recommended_actions=[
                "Review flagged donations and pending payouts.",
                "Hold suspicious payouts for analyst approval (simulated only).",
            ],
        )

        # Agent 3: Graph (same incident snapshot as Cyber and Financial agents)
        graph_output = incident_analysis(
            incident_id,
            events=events,
            transactions=transactions,
        )
        graph_score = {"HIGH": 85, "MEDIUM": 60, "LOW": 25}.get(graph_output.get("coordination_indicator"), 25)
        graph_result = AgentResult(
            incident_id=incident_id,
            agent="graph_analyst",
            risk_score=graph_score,
            findings=[
                AgentFinding(
                    finding_id=f"GRAPH-F{i + 1}",
                    title=f.get("finding_type", "GRAPH_FINDING"),
                    description=f.get("description", ""),
                    evidence_ids=f.get("evidence_event_ids", []),
                    confidence=0.90,
                )
                for i, f in enumerate(graph_output.get("findings", []))
            ],
            recommended_actions=[graph_output.get("recommendation", "Review graph relationships.")],
        )

        agent_results = [cyber_result, financial_result, graph_result]

        referenced_ids = {
            evidence_id
            for result in agent_results
            for finding in result.findings
            for evidence_id in finding.evidence_ids
        }
        if not registry.validate(referenced_ids, incident_id):
            raise ValueError("Evidence validation failed: unknown evidence or incident mismatch")

        report = self.lead_investigator.investigate(
            incident_id=incident_id,
            agent_results=agent_results,
            valid_evidence_ids=referenced_ids,
        ).model_dump()
        if not report.get("confirmed_observations"):
            report["investigation_status"] = "INCOMPLETE"
        return report, {
            "cyber": cyber_output,
            "financial": financial_output,
            "graph": graph_output,
        }, len(evidence_records)

    @staticmethod
    def _classify_action(recommendation: str) -> str:
        r = recommendation.lower()
        if "payout" in r or "hold" in r or "fund" in r:
            return "SIMULATED_PAYOUT_HOLD_REVIEW"
        if "account" in r or "credential" in r or "mfa" in r:
            return "SIMULATED_ACCOUNT_REVIEW"
        if "monitor" in r:
            return "MONITORING_REVIEW"
        return "ANALYST_REVIEW"
