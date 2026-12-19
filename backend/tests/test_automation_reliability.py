"""Reliability rules for automatic four-agent investigations."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.db import Database, new_id, utc_now
from app.services.orchestrator import Orchestrator


INCIDENT = "AUTO-TEST-001"


def _make_db(tmp_path) -> Database:
    db = Database(tmp_path / "automation.db")
    db.init()
    return db


def _events(count: int = 4):
    return [
        {
            "event_id": f"AE-{i}",
            "incident_id": INCIDENT,
            "event_type": "login_failed" if i < 3 else "login_success",
            "timestamp": f"2026-12-18T10:0{i}:00Z",
            "user_id": "USER-1",
            "device_id": "DEV-1",
            "ip_address": "198.51.100.10",
            "success": i >= 3,
            "synthetic": True,
            "metadata": {},
        }
        for i in range(count)
    ]


def _transactions():
    return [
        {"transaction_id": "AT-1", "type": "donation", "donor_id": "DONOR-1", "campaign_id": "WINTER", "recipient_id": "USER-1", "amount": 100, "currency": "USD", "timestamp": "2026-12-18T09:00:00Z", "status": "completed", "synthetic": True},
        {"transaction_id": "AT-2", "type": "payout", "campaign_id": "WINTER", "recipient_id": "WALLET-UNKNOWN", "amount": 1200, "currency": "USD", "timestamp": "2026-12-18T09:30:00Z", "status": "pending", "synthetic": True},
    ]


def test_investigation_requires_both_event_and_transaction(tmp_path):
    db = _make_db(tmp_path)
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)

    result = orch.ingest_events(INCIDENT, _events(), auto_investigate=True)
    assert result["investigation"]["status"] == "insufficient_data"
    assert db.counts(INCIDENT)["investigations"] == 0

    result = orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=True)
    assert result["investigation"]["status"] == "completed"
    assert db.counts(INCIDENT)["investigations"] == 1


def test_duplicate_ingestion_does_not_create_duplicate_investigation(tmp_path):
    db = _make_db(tmp_path)
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    orch.ingest_events(INCIDENT, _events(), auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=True)

    duplicated_events = orch.ingest_events(INCIDENT, _events(), auto_investigate=True)
    duplicated_tx = orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=True)

    assert duplicated_events["inserted"] == 0
    assert duplicated_tx["inserted"] == 0
    assert duplicated_events["investigation"] is None
    assert duplicated_tx["investigation"] is None
    assert db.counts(INCIDENT)["investigations"] == 1


def test_source_change_marks_report_stale_and_blocks_actions(tmp_path, monkeypatch):
    import app.main as main

    db = _make_db(tmp_path)
    main.db = db
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    orch.ingest_events(INCIDENT, _events(), auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=True)
    actions = db.list_response_actions(INCIDENT)
    assert actions

    client = TestClient(main.app)
    assert client.post(
        f"/api/v1/response-actions/{actions[0]['action_id']}/approve",
        json={"actor": "analyst.alice"},
    ).status_code == 200

    # New source data immediately marks the old report stale, even before
    # a newer investigation is started.
    orch.ingest_events(INCIDENT, [{
        "event_id": "AE-new",
        "incident_id": INCIDENT,
        "event_type": "cloud_access",
        "timestamp": "2026-12-18T10:10:00Z",
        "user_id": "USER-1",
        "ip_address": "198.51.100.10",
        "cloud_resource_id": "arn:aws:iam::123456789012:user/backup",
        "synthetic": True,
        "metadata": {"eventName": "CreateAccessKey"},
    }], auto_investigate=False)

    latest = db.latest_investigation(INCIDENT)
    assert latest is not None and latest["is_stale"] is True
    assert db.get_incident(INCIDENT)["investigation_needed"] == 1

    pending = [a for a in db.list_response_actions(INCIDENT) if a["status"] == "pending"]
    if pending:
        response = client.post(
            f"/api/v1/response-actions/{pending[0]['action_id']}/approve",
            json={"actor": "analyst.alice"},
        )
        assert response.status_code == 409


@pytest.mark.parametrize("newer_status", ["running", "failed"])
def test_newer_running_or_failed_investigation_blocks_old_actions(tmp_path, monkeypatch, newer_status):
    import app.main as main

    db = _make_db(tmp_path)
    main.db = db
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    orch.ingest_events(INCIDENT, _events(), auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=True)
    old_action = db.list_response_actions(INCIDENT)[0]

    with db.write_session() as conn:
        now = utc_now()
        conn.execute(
            """
            INSERT INTO investigations (
                investigation_id, incident_id, status, trigger, snapshot_hash,
                source_revision, is_stale, input_summary_json, created_at, updated_at
            ) VALUES (?, ?, ?, 'test', 'newer', 0, 0, '{}', ?, ?)
            """,
            (new_id("INV"), INCIDENT, newer_status, now, now),
        )

    response = TestClient(main.app).post(
        f"/api/v1/response-actions/{old_action['action_id']}/approve",
        json={"actor": "analyst.alice"},
    )
    assert response.status_code == 409


def test_failed_investigation_can_be_retried(tmp_path):
    db = _make_db(tmp_path)
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    orch.ingest_events(INCIDENT, _events(), auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=False)

    original = orch._execute_pipeline
    state = {"fail": True}

    def flaky_pipeline(incident_id, events, transactions):
        if state["fail"]:
            state["fail"] = False
            raise RuntimeError("simulated transient failure")
        return original(incident_id, events, transactions)

    orch._execute_pipeline = flaky_pipeline
    with pytest.raises(RuntimeError, match="transient failure"):
        orch.maybe_run_investigation(INCIDENT, trigger="test-failure")

    failed = db.latest_investigation(INCIDENT)
    assert failed is not None and failed["status"] == "failed"

    retried = orch.maybe_run_investigation(INCIDENT, trigger="retry")
    assert retried["status"] == "completed"
    assert retried["investigation"]["investigation_id"] != failed["investigation_id"]
    assert retried["investigation"]["status"] == "completed"


def test_records_added_during_active_run_are_reinvestigated(tmp_path):
    db = _make_db(tmp_path)
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    orch.ingest_events(INCIDENT, _events(), auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=False)

    original = orch._execute_pipeline
    state = {"inserted": False}

    def pipeline_with_late_event(incident_id, events, transactions):
        if not state["inserted"]:
            state["inserted"] = True
            db.insert_security_events(incident_id, [{
                "event_id": "AE-late",
                "incident_id": incident_id,
                "event_type": "cloud_access",
                "timestamp": "2026-12-18T10:20:00Z",
                "user_id": "USER-1",
                "ip_address": "198.51.100.10",
                "cloud_resource_id": "arn:aws:iam::123456789012:user/backup",
                "synthetic": True,
                "metadata": {"eventName": "CreateAccessKey"},
            }], source="late")
        return original(incident_id, events, transactions)

    orch._execute_pipeline = pipeline_with_late_event
    result = orch.maybe_run_investigation(INCIDENT, trigger="initial")

    assert result["status"] == "completed_with_follow_up"
    investigations = db.list_investigations(INCIDENT)
    assert len(investigations) >= 2
    assert investigations[0]["input_summary"]["event_count"] == 5
    assert db.get_incident(INCIDENT)["investigation_needed"] == 0


def test_concurrent_ingestion_cannot_miss_an_investigation(tmp_path):
    db = _make_db(tmp_path)
    orch = Orchestrator(db)
    orch.ensure_incident(INCIDENT)
    base_event = _events(1)
    orch.ingest_events(INCIDENT, base_event, auto_investigate=False)
    orch.ingest_transactions(INCIDENT, _transactions(), auto_investigate=False)

    def ingest(index: int):
        return orch.ingest_events(INCIDENT, [{
            "event_id": f"AE-concurrent-{index}",
            "incident_id": INCIDENT,
            "event_type": "login_success",
            "timestamp": f"2026-12-18T10:2{index}:00Z",
            "user_id": "USER-2",
            "device_id": "DEV-1",
            "ip_address": "198.51.100.10",
            "success": True,
            "synthetic": True,
            "metadata": {},
        }], auto_investigate=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(ingest, (1, 2)))

    assert sum(result["inserted"] for result in results) == 2
    assert db.counts(INCIDENT)["events"] == 3
    assert not db.has_running_investigation(INCIDENT)

    completed = db.latest_investigation(INCIDENT, status="completed")
    assert completed is not None
    assert completed["input_summary"]["event_count"] == 3
