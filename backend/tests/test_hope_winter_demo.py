"""Reproducible synthetic HopeWinter demonstration checks."""


def _client(tmp_path):
    import app.main as main
    from app.db import Database
    from fastapi.testclient import TestClient

    main.db = Database(tmp_path / "demo.db")
    main.db.init()
    return TestClient(main.app), main.db


def test_hope_winter_demo_is_complete_idempotent_and_non_destructive(tmp_path):
    client, db = _client(tmp_path)
    client.post("/api/v1/incidents", json={"incident_id": "UNRELATED-001", "title": "Keep me"})

    first = client.post("/api/v1/demo/hope-winter/initialize")
    assert first.status_code == 200
    demo = first.json()
    assert demo["synthetic"] is True
    assert demo["investigation"]["status"] == "completed"
    assert demo["investigation"]["financial_exposure_currency"] == "USD"
    assert demo["investigation"]["financial_exposure"] == 1200.0
    assert "not confirmed" in demo["investigation"]["financial_exposure_note"].lower()
    assert "not confirmed" in demo["note"].lower()
    assert all(count > 0 for count in demo["agent_finding_counts"].values())
    assert demo["approved_action"] is None
    actions = db.list_response_actions("HOPEWINTER-001")
    assert actions and all(a["status"] == "pending" for a in actions)
    decision = client.post(f"/api/v1/response-actions/{actions[0]['action_id']}/approve",
                           json={"actor": "analyst.demo", "reason": "Reviewed synthetic evidence"})
    assert decision.json()["action"]["status"] == "approved"
    assert "SIMULATED" in decision.json()["action"]["outcome"]

    incident_ids = {incident["incident_id"] for incident in client.get("/api/v1/incidents").json()["incidents"]}
    assert {"UNRELATED-001", "HOPEWINTER-001"}.issubset(incident_ids)

    # Re-running is idempotent: no extra incident or duplicate investigation.
    second = client.post("/api/v1/demo/hope-winter/initialize")
    assert second.status_code == 200
    assert sum(a["status"] == "approved" for a in db.list_response_actions("HOPEWINTER-001")) == 1
    assert second.json()["investigation"]["investigation_id"] == demo["investigation"]["investigation_id"]
    assert {incident["incident_id"] for incident in client.get("/api/v1/incidents").json()["incidents"]} == incident_ids

    graph = client.get("/api/graph/HOPEWINTER-001").json()
    assert graph["source"] == "database"
    relationships = {edge["relationship"] for edge in graph["edges"]}
    assert {"DONATED", "FOR_CAMPAIGN", "PAID_TO", "ASSOCIATED_WITH", "LOGGED_IN_FROM"}.issubset(relationships)

    audit_events = [entry["event_type"] for entry in client.get("/api/v1/incidents/HOPEWINTER-001/audit").json()["audit_log"]]
    assert "investigation.completed" in audit_events
    assert "response_action.approved" in audit_events
