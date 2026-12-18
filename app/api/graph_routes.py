from fastapi import APIRouter, HTTPException
from app.models.schemas import RebuildRequest
from app.services.graph_service import graph_for_incident, serialize_graph, incident_analysis
from app.graph.detectors import detect_shared_ips, detect_shared_devices, detect_suspicious_clusters

router = APIRouter(prefix="/api/graph", tags=["graph-intelligence"])

def _load_or_404(incident_id):
    events, graph = graph_for_incident(incident_id)
    if not events:
        raise HTTPException(status_code=404, detail="Incident not found in sample dataset")
    return events, graph

@router.get("/{incident_id}")
def get_graph(incident_id: str):
    _, graph = _load_or_404(incident_id)
    return {"incident_id": incident_id, **serialize_graph(graph)}

@router.get("/{incident_id}/connections")
def get_connections(incident_id: str):
    _, graph = _load_or_404(incident_id)
    return {"incident_id": incident_id,
            "shared_ips": detect_shared_ips(graph),
            "shared_devices": detect_shared_devices(graph)}

@router.get("/{incident_id}/clusters")
def get_clusters(incident_id: str):
    _, graph = _load_or_404(incident_id)
    return {"incident_id": incident_id, "clusters": detect_suspicious_clusters(graph)}

@router.get("/{incident_id}/analysis")
def get_analysis(incident_id: str):
    _load_or_404(incident_id)
    return incident_analysis(incident_id)

@router.post("/rebuild")
def rebuild_graph(request: RebuildRequest):
    ids = sorted({e.incident_id for e in request.events})
    return {"message": "Graph analysis completed",
            "incidents": {i: incident_analysis(i, request.events) for i in ids}}
