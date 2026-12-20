import os
from fastapi.testclient import TestClient


def _make_client(tmp_path):
    os.environ["SENTINELX_DB_PATH"] = str(tmp_path / "test.db")
    # Reload app module state by constructing a fresh app? Easier: patch db.
    from app.db import Database
    import app.main as main

    main.db = Database(os.environ["SENTINELX_DB_PATH"])
    main.db.init()
    return TestClient(main.app), main.db


def test_ingest_auto_investigate_and_response_workflow(tmp_path):
    client, db = _make_client(tmp_path)
    incident = "HW-TEST-001"

    r = client.post("/api/v1/incidents", json={"incident_id": incident, "title": "HopeWinter"})
    assert r.status_code == 200

    events = [
        {"event_id":"E1","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:00:00Z","user_id":"ORG-104","device_id":"DEV-22","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E2","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:01:00Z","user_id":"ORG-104","device_id":"DEV-22","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E3","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:02:00Z","user_id":"ORG-104","device_id":"DEV-22","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E4","incident_id":incident,"event_type":"login_success","timestamp":"2026-12-18T10:03:00Z","user_id":"ORG-104","device_id":"DEV-22","ip_address":"198.51.100.10","success":True,"synthetic":True,"metadata":{}},
        {"event_id":"E5","incident_id":incident,"event_type":"cloud_access","timestamp":"2026-12-18T10:05:00Z","user_id":"ORG-104","ip_address":"198.51.100.10","cloud_resource_id":"arn:aws:iam::123:user/backup","synthetic":True,"metadata":{"eventName":"CreateAccessKey"}},
        {"event_id":"E6","incident_id":incident,"event_type":"login_success","timestamp":"2026-12-18T10:06:00Z","user_id":"ORG-205","device_id":"DEV-22","ip_address":"198.51.100.10","success":True,"suspicious":True,"synthetic":True,"metadata":{}},
        {"event_id":"E7","incident_id":incident,"event_type":"login_success","timestamp":"2026-12-18T10:07:00Z","user_id":"ORG-104","device_id":"DEV-22","ip_address":"198.51.100.10","success":True,"suspicious":True,"synthetic":True,"metadata":{}},
    ]
    txs = [
        {"transaction_id":"T1","type":"donation","donor_id":"DONOR-01","campaign_id":"HOPEWINTER","recipient_id":"ORG-104","amount":100,"timestamp":"2026-12-18T09:00:00Z","status":"completed","synthetic":True},
        {"transaction_id":"T2","type":"donation","donor_id":"DONOR-01","campaign_id":"HOPEWINTER","recipient_id":"ORG-104","amount":150,"timestamp":"2026-12-18T09:10:00Z","status":"completed","synthetic":True},
        {"transaction_id":"T3","type":"donation","donor_id":"DONOR-01","campaign_id":"HOPEWINTER","recipient_id":"ORG-104","amount":200,"timestamp":"2026-12-18T09:20:00Z","status":"completed","synthetic":True},
        {"transaction_id":"T4","type":"payout","campaign_id":"HOPEWINTER","recipient_id":"WALLET-UNKNOWN","amount":1200,"timestamp":"2026-12-18T09:30:00Z","status":"pending","synthetic":True},
    ]

    r = client.post(f"/api/v1/incidents/{incident}/events", json={"source":"synthetic","auto_investigate":False,"events":events})
    assert r.status_code == 200
    assert r.json()["inserted"] == 7

    r = client.post(f"/api/v1/incidents/{incident}/transactions", json={"source":"synthetic","auto_investigate":True,"transactions":txs})
    assert r.status_code == 200
    body = r.json()
    assert body["inserted"] == 4
    assert body["investigation"]["status"] == "completed"

    r = client.get(f"/api/v1/incidents/{incident}/investigations/latest")
    assert r.status_code == 200
    inv = r.json()["investigation"]
    report = inv["report"]
    assert report["severity"] in {"HIGH", "CRITICAL", "MEDIUM"}
    assert report["financial_exposure"] == 1200.0
    assert len(report["confirmed_observations"]) > 0
    assert inv["specialist_results"]["cyber"]["risk_score"] > 0

    # duplicate snapshot
    r = client.post(f"/api/v1/incidents/{incident}/investigate", json={"trigger":"manual","force":False})
    assert r.status_code == 200
    assert r.json()["status"] == "duplicate_snapshot"

    # response actions
    r = client.get(f"/api/v1/incidents/{incident}/response-actions")
    assert r.status_code == 200
    actions = r.json()["response_actions"]
    assert len(actions) >= 1
    action_id = actions[0]["action_id"]

    r = client.post(f"/api/v1/response-actions/{action_id}/approve", json={"actor":"analyst.alice","reason":"simulated review"})
    assert r.status_code == 200
    assert r.json()["action"]["status"] == "approved"
    assert "SIMULATED" in (r.json()["action"]["outcome"] or "")

    # audit log
    r = client.get(f"/api/v1/incidents/{incident}/audit")
    assert r.status_code == 200
    events_logged = [e["event_type"] for e in r.json()["audit_log"]]
    assert "investigation.completed" in events_logged
    assert "response_action.approved" in events_logged


def test_outdated_action_cannot_be_approved(tmp_path):
    client, db = _make_client(tmp_path)
    incident = "HW-TEST-002"
    client.post("/api/v1/incidents", json={"incident_id": incident})
    # first snapshot
    client.post(f"/api/v1/incidents/{incident}/events", json={"auto_investigate":True,"events":[
        {"event_id":"E1","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:00:00Z","user_id":"U1","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E2","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:01:00Z","user_id":"U1","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E3","incident_id":incident,"event_type":"login_failed","timestamp":"2026-12-18T10:02:00Z","user_id":"U1","ip_address":"198.51.100.10","success":False,"synthetic":True,"metadata":{}},
        {"event_id":"E4","incident_id":incident,"event_type":"login_success","timestamp":"2026-12-18T10:03:00Z","user_id":"U1","ip_address":"198.51.100.10","success":True,"synthetic":True,"metadata":{}},
    ]})
    # Sufficiency rule: four-agent investigation requires cyber + financial data.
    client.post(f"/api/v1/incidents/{incident}/transactions", json={"auto_investigate":True,"transactions":[
        {"transaction_id":"T1","type":"donation","donor_id":"DONOR-01","campaign_id":"HOPEWINTER","recipient_id":"U1","amount":100,"currency":"USD","timestamp":"2026-12-18T09:00:00Z","status":"completed","synthetic":True},
        {"transaction_id":"T2","type":"payout","campaign_id":"HOPEWINTER","recipient_id":"WALLET-UNKNOWN","amount":1200,"currency":"USD","timestamp":"2026-12-18T09:30:00Z","status":"pending","synthetic":True},
    ]})
    actions1 = client.get(f"/api/v1/incidents/{incident}/response-actions").json()["response_actions"]
    assert actions1
    old_action_id = actions1[-1]["action_id"]

    # second snapshot (new event changes hash)
    client.post(f"/api/v1/incidents/{incident}/events", json={"auto_investigate":True,"events":[
        {"event_id":"E5","incident_id":incident,"event_type":"cloud_access","timestamp":"2026-12-18T10:05:00Z","user_id":"U1","ip_address":"198.51.100.10","cloud_resource_id":"arn:aws:iam::123:user/backup","synthetic":True,"metadata":{"eventName":"CreateAccessKey"}},
    ]})
    r = client.post(f"/api/v1/response-actions/{old_action_id}/approve", json={"actor":"analyst.alice","reason":"old"})
    assert r.status_code == 409
