"""Graph Intelligence must use incident-scoped persisted records."""


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELX_GRAPH_ALLOW_SAMPLE_FALLBACK", "0")
    from app.db import Database
    import app.main as main

    main.db = Database(tmp_path / "graph.db")
    main.db.init()
    from fastapi.testclient import TestClient
    return TestClient(main.app), main.db


def _seed(tmp_path, monkeypatch):
    client, db = _client(tmp_path, monkeypatch)
    a = "GRAPH-A"
    b = "GRAPH-B"

    assert client.post("/api/v1/incidents", json={"incident_id": a, "title": "A"}).status_code == 200
    assert client.post("/api/v1/incidents", json={"incident_id": b, "title": "B"}).status_code == 200

    client.post(f"/api/v1/incidents/{a}/events", json={"auto_investigate": False, "events": [
        {"event_id": "A-E1", "incident_id": a, "event_type": "login_failed", "timestamp": "2026-12-18T10:00:00Z", "user_id": "UA-1", "device_id": "DEV-A", "ip_address": "198.51.100.10", "success": False, "synthetic": True, "metadata": {}},
        {"event_id": "A-E2", "incident_id": a, "event_type": "login_success", "timestamp": "2026-12-18T10:01:00Z", "user_id": "UA-2", "device_id": "DEV-A", "ip_address": "198.51.100.10", "success": True, "suspicious": True, "synthetic": True, "metadata": {}},
    ]})
    client.post(f"/api/v1/incidents/{a}/transactions", json={"auto_investigate": False, "transactions": [
        {"transaction_id": "A-T1", "incident_id": a, "type": "donation", "donor_id": "DA-1", "campaign_id": "CAMPAIGN-A", "recipient_id": "RA-1", "amount": 100, "currency": "USD", "timestamp": "2026-12-18T09:00:00Z", "status": "completed", "synthetic": True},
        {"transaction_id": "A-T2", "incident_id": a, "type": "payout", "campaign_id": "CAMPAIGN-A", "recipient_id": "RA-1", "amount": 1200, "currency": "USD", "timestamp": "2026-12-18T09:30:00Z", "status": "pending", "synthetic": True},
    ]})

    client.post(f"/api/v1/incidents/{b}/events", json={"auto_investigate": False, "events": [
        {"event_id": "B-E1", "incident_id": b, "event_type": "login_failed", "timestamp": "2026-12-18T11:00:00Z", "user_id": "UB-1", "device_id": "DEV-B", "ip_address": "203.0.113.10", "success": False, "synthetic": True, "metadata": {}},
    ]})
    client.post(f"/api/v1/incidents/{b}/transactions", json={"auto_investigate": False, "transactions": [
        {"transaction_id": "B-T1", "incident_id": b, "type": "donation", "donor_id": "DB-1", "campaign_id": "CAMPAIGN-B", "recipient_id": "RB-1", "amount": 50, "currency": "USD", "timestamp": "2026-12-18T11:10:00Z", "status": "completed", "synthetic": True},
    ]})
    return client, db, a, b


def test_graph_is_database_backed_with_real_nodes_edges_and_evidence(tmp_path, monkeypatch):
    client, _, a, _ = _seed(tmp_path, monkeypatch)

    response = client.get(f"/api/graph/{a}")
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "database"
    assert body["event_count"] == 2
    assert body["transaction_count"] == 2

    node_ids = {node["id"] for node in body["nodes"]}
    assert {
        "USER:UA-1",
        "DEVICE:DEV-A",
        "IP_ADDRESS:198.51.100.10",
        "TRANSACTION:A-T1",
        "CAMPAIGN:CAMPAIGN-A",
        "RECIPIENT:RA-1",
        "DONOR:DA-1",
    }.issubset(node_ids)

    relationships = {edge["relationship"] for edge in body["edges"]}
    assert {
        "ASSOCIATED_WITH",
        "LOGGED_IN_FROM",
        "DONATED",
        "FOR_CAMPAIGN",
        "PAID_TO",
    }.issubset(relationships)
    assert all(edge.get("evidence_event_id") for edge in body["edges"])
    # Evidence metadata must never overwrite the graph edge endpoints.
    assert {edge["source"] for edge in body["edges"]}.issubset(node_ids)
    assert {edge["target"] for edge in body["edges"]}.issubset(node_ids)

    evidence_ids = {
        evidence
        for edge in body["edges"]
        for evidence in edge.get("evidence_event_ids", [])
    }
    assert {"A-E1", "A-E2", "FIN-A-T1", "FIN-A-T2"}.issubset(evidence_ids)
    assert all(edge.get("timestamp") for edge in body["edges"])


def test_graph_connections_include_campaign_and_recipient_relationships(tmp_path, monkeypatch):
    client, _, a, _ = _seed(tmp_path, monkeypatch)

    response = client.get(f"/api/graph/{a}/connections")
    assert response.status_code == 200
    body = response.json()
    assert body["shared_ips"][0]["entity_id"] == "198.51.100.10"
    assert body["shared_devices"][0]["entity_id"] == "DEV-A"
    assert body["shared_campaigns"][0]["entity_id"] == "CAMPAIGN-A"
    assert body["shared_campaigns"][0]["transaction_count"] == 2
    assert body["shared_recipients"][0]["entity_id"] == "RA-1"
    assert "A-E1" in body["shared_ips"][0]["evidence_event_ids"]

    analysis = client.get(f"/api/graph/{a}/analysis").json()
    assert analysis["graph_source"] == "database"
    assert analysis["transactions_analyzed"] == 2
    assert {"SHARED_IP", "SHARED_DEVICE", "SHARED_CAMPAIGN", "SHARED_RECIPIENT"}.issubset(
        {finding["finding_type"] for finding in analysis["findings"]}
    )


def test_graph_does_not_leak_cross_incident_data(tmp_path, monkeypatch):
    client, _, a, b = _seed(tmp_path, monkeypatch)

    body = client.get(f"/api/graph/{a}").json()
    serialized = str(body)
    for forbidden in ("B-E1", "B-T1", "CAMPAIGN-B", "RB-1", "DEV-B", "203.0.113.10"):
        assert forbidden not in serialized

    other = client.get(f"/api/graph/{b}").json()
    assert other["event_count"] == 1
    assert other["transaction_count"] == 1
    assert "CAMPAIGN-A" not in str(other)
