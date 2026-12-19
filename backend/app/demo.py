"""Reproducible synthetic HopeWinter Foundation demonstration seed.

All records are explicitly synthetic. The seed only upserts one dedicated
incident; it never deletes or modifies unrelated incident records. Response
actions are simulated and recorded as analyst-approved in the audit trail.
"""

from __future__ import annotations

import json
from typing import Any

from app.db import Database
from app.services.orchestrator import Orchestrator

INCIDENT_ID = "HOPEWINTER-001"
TITLE = "HopeWinter Foundation winter relief campaign (synthetic demo)"
CAMPAIGN_ID = "HOPEWINTER-WINTER-RELIEF-2026"

DEMO_NOTE = (
    "Synthetic demonstration data. Financial figures are potentially exposed "
    "funds pending review, not confirmed financial loss. No real payments, "
    "account blocks, or AWS changes are performed."
)

EVENTS: list[dict[str, Any]] = [
    {
        "event_id": "HW-E01", "incident_id": INCIDENT_ID, "event_type": "login_failed",
        "timestamp": "2026-12-18T10:00:00Z", "user_id": "ORG-104",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": False,
        "synthetic": True, "source": "synthetic-demo", "metadata": {"result": "failure"},
    },
    {
        "event_id": "HW-E02", "incident_id": INCIDENT_ID, "event_type": "login_failed",
        "timestamp": "2026-12-18T10:01:00Z", "user_id": "ORG-104",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": False,
        "synthetic": True, "source": "synthetic-demo", "metadata": {"result": "failure"},
    },
    {
        "event_id": "HW-E03", "incident_id": INCIDENT_ID, "event_type": "login_failed",
        "timestamp": "2026-12-18T10:02:00Z", "user_id": "ORG-104",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": False,
        "synthetic": True, "source": "synthetic-demo", "metadata": {"result": "failure"},
    },
    {
        "event_id": "HW-E04", "incident_id": INCIDENT_ID, "event_type": "login_success",
        "timestamp": "2026-12-18T10:03:00Z", "user_id": "ORG-104",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": True,
        "synthetic": True, "source": "synthetic-demo", "metadata": {"result": "success"},
    },
    {
        "event_id": "HW-E05", "incident_id": INCIDENT_ID, "event_type": "cloud_access",
        "timestamp": "2026-12-18T10:05:00Z", "user_id": "ORG-104",
        "ip_address": "198.51.100.10",
        "cloud_resource_id": "arn:aws:iam::123456789012:user/backup",
        "synthetic": True, "source": "synthetic-demo",
        "metadata": {"eventName": "CreateAccessKey", "result": "success"},
    },
    {
        "event_id": "HW-E06", "incident_id": INCIDENT_ID, "event_type": "login_success",
        "timestamp": "2026-12-18T10:06:00Z", "user_id": "ORG-205",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": True,
        "suspicious": True, "synthetic": True, "source": "synthetic-demo",
        "metadata": {"result": "success", "note": "same device and IP as ORG-104"},
    },
    {
        "event_id": "HW-E07", "incident_id": INCIDENT_ID, "event_type": "login_success",
        "timestamp": "2026-12-18T10:07:00Z", "user_id": "ORG-104",
        "device_id": "DEV-22", "ip_address": "198.51.100.10", "success": True,
        "suspicious": True, "synthetic": True, "source": "synthetic-demo",
        "metadata": {"result": "success", "note": "post-privilege-change authentication"},
    },
]


TRANSACTIONS: list[dict[str, Any]] = [
    {
        "transaction_id": "HW-T01", "incident_id": INCIDENT_ID, "type": "donation",
        "donor_id": "DONOR-01", "campaign_id": CAMPAIGN_ID,
        "recipient_id": "ORG-104", "amount": 100, "currency": "USD",
        "timestamp": "2026-12-18T09:00:00Z", "status": "completed", "synthetic": True,
    },
    {
        "transaction_id": "HW-T02", "incident_id": INCIDENT_ID, "type": "donation",
        "donor_id": "DONOR-01", "campaign_id": CAMPAIGN_ID,
        "recipient_id": "ORG-104", "amount": 150, "currency": "USD",
        "timestamp": "2026-12-18T09:10:00Z", "status": "completed", "synthetic": True,
    },
    {
        "transaction_id": "HW-T03", "incident_id": INCIDENT_ID, "type": "donation",
        "donor_id": "DONOR-02", "campaign_id": CAMPAIGN_ID,
        "recipient_id": "ORG-205", "amount": 200, "currency": "USD",
        "timestamp": "2026-12-18T09:20:00Z", "status": "completed", "synthetic": True,
    },
    {
        "transaction_id": "HW-T04", "incident_id": INCIDENT_ID, "type": "payout",
        "campaign_id": CAMPAIGN_ID, "recipient_id": "WALLET-UNKNOWN",
        "amount": 1200, "currency": "USD", "timestamp": "2026-12-18T09:30:00Z",
        "status": "pending", "synthetic": True,
        "metadata": {"note": "pending synthetic payout; not a confirmed loss"},
    },
]


def initialize_hope_winter_demo(db: Database, actor: str = "analyst.demo") -> dict[str, Any]:
    """Create/refresh only the dedicated demo incident and run the real pipeline."""
    orch = Orchestrator(db)
    orch.ensure_incident(
        INCIDENT_ID,
        title=TITLE,
    )
    with db.write_session() as conn:
        conn.execute(
            "UPDATE incidents SET metadata_json=? WHERE incident_id=?",
            (
                json.dumps({
                    "synthetic": True,
                    "demo": "hope-winter",
                    "note": "Potentially exposed funds are not confirmed losses",
                }),
                INCIDENT_ID,
            ),
        )

    events_result = orch.ingest_events(
        INCIDENT_ID,
        [dict(event) for event in EVENTS],
        source="synthetic-demo",
        auto_investigate=False,
    )
    transactions_result = orch.ingest_transactions(
        INCIDENT_ID,
        [dict(tx) for tx in TRANSACTIONS],
        source="synthetic-demo",
        auto_investigate=True,
    )
    # Idempotent: if both batches were duplicates, the duplicate-snapshot check
    # returns the existing report instead of creating another investigation.
    investigation_result = orch.maybe_run_investigation(
        INCIDENT_ID, trigger="hope_winter_demo_initialize"
    )

    approval = None
    pending_actions = [a for a in db.list_response_actions(INCIDENT_ID) if a["status"] == "pending"]
    if pending_actions:
        try:
            approval = db.decide_response_action(
                pending_actions[0]["action_id"],
                "approved",
                actor=actor,
                reason=(
                    "Synthetic HopeWinter demonstration approval. Simulated only; "
                    "no real-world payment, account, or cloud action was taken."
                ),
            )
        except ValueError:
            # The action may have become stale if data changed concurrently.
            approval = None

    latest = db.latest_investigation(INCIDENT_ID)
    report = latest.get("report") if latest else None
    specialist_results = latest.get("specialist_results") if latest else {}
    finding_counts = {
        name: len((result or {}).get("findings", []))
        for name, result in specialist_results.items()
    }

    return {
        "incident_id": INCIDENT_ID,
        "title": TITLE,
        "synthetic": True,
        "note": DEMO_NOTE,
        "events": events_result,
        "transactions": transactions_result,
        "investigation": {
            "investigation_id": latest["investigation_id"] if latest else None,
            "status": latest["status"] if latest else None,
            "is_stale": latest.get("is_stale", False) if latest else False,
            "severity": report.get("severity") if report else None,
            "overall_risk_score": report.get("overall_risk_score") if report else None,
            "financial_exposure": report.get("financial_exposure") if report else None,
            "financial_exposure_currency": report.get("financial_exposure_currency") if report else None,
            "financial_exposure_note": report.get("financial_exposure_note") if report else None,
        },
        "agent_finding_counts": finding_counts,
        "approved_action": approval,
        "response_actions_total": len(db.list_response_actions(INCIDENT_ID)),
        "audit_entries_total": len(db.list_audit_log(INCIDENT_ID)),
        "investigation_trigger_result": investigation_result["status"],
    }
