from fastapi.testclient import TestClient

from app.main import app
from app.services.graph_service import graph_for_incident
from app.graph.detectors import detect_shared_ips, detect_shared_devices

client = TestClient(app)


def test_shared_ip():
    _, graph = graph_for_incident("SX-001")
    assert any(
        x["entity_id"] == "192.0.2.10" and x["accounts"] == ["ORG-104", "ORG-205"]
        for x in detect_shared_ips(graph)
    )


def test_shared_device():
    _, graph = graph_for_incident("SX-001")
    assert any(
        x["entity_id"] == "DEV-22" and x["accounts"] == ["ORG-104", "ORG-205"]
        for x in detect_shared_devices(graph)
    )


def test_analysis_has_event_evidence():
    response = client.get("/api/graph/SX-001/analysis")
    assert response.status_code == 200
    assert {"EV-101", "EV-105"}.issubset(set(response.json()["evidence_event_ids"]))


def test_graph_endpoint():
    response = client.get("/api/graph/SX-001")
    assert response.status_code == 200
    body = response.json()
    assert body["nodes"] and body["edges"]


def test_unknown_incident():
    assert client.get("/api/graph/UNKNOWN").status_code == 404
