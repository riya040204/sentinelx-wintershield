from fastapi import APIRouter, HTTPException

from app.models.schemas import RebuildRequest
from app.services.graph_service import (
    graph_for_incident_detailed,
    incident_analysis,
    serialize_graph,
)
from app.graph.detectors import (
    detect_shared_ips,
    detect_shared_devices,
    detect_shared_campaigns,
    detect_shared_recipients,
    detect_suspicious_clusters,
)

router = APIRouter(prefix="/api/graph", tags=["graph-intelligence"])


def _load_or_404(incident_id: str):
    events, graph, meta = graph_for_incident_detailed(incident_id)
    if not events:
        raise HTTPException(status_code=404, detail="Incident not found in persisted data or sample dataset")
    return events, graph, meta


@router.get("/{incident_id}")
def get_graph(incident_id: str):
    _, graph, meta = _load_or_404(incident_id)
    return {
        "incident_id": incident_id,
        "source": meta["source"],
        "event_count": meta["event_count"],
        "transaction_count": meta["transaction_count"],
        **serialize_graph(graph),
    }


@router.get("/{incident_id}/connections")
def get_connections(incident_id: str):
    _, graph, meta = _load_or_404(incident_id)
    return {
        "incident_id": incident_id,
        "source": meta["source"],
        "shared_ips": detect_shared_ips(graph),
        "shared_devices": detect_shared_devices(graph),
        "shared_campaigns": detect_shared_campaigns(graph),
        "shared_recipients": detect_shared_recipients(graph),
    }


@router.get("/{incident_id}/clusters")
def get_clusters(incident_id: str):
    _, graph, meta = _load_or_404(incident_id)
    return {
        "incident_id": incident_id,
        "source": meta["source"],
        "clusters": detect_suspicious_clusters(graph),
    }


@router.get("/{incident_id}/analysis")
def get_analysis(incident_id: str):
    _load_or_404(incident_id)
    return incident_analysis(incident_id)


@router.post("/rebuild")
def rebuild_graph(request: RebuildRequest):
    ids = sorted({e.incident_id for e in request.events})
    for tx in request.transactions:
        if tx.get("incident_id"):
            ids.append(str(tx["incident_id"]))
    ids = sorted(set(ids))
    return {
        "message": "Graph analysis completed",
        "incidents": {
            i: incident_analysis(
                i,
                events=[e.model_dump() for e in request.events if e.incident_id == i],
                transactions=[
                    tx for tx in request.transactions
                    if not tx.get("incident_id") or str(tx["incident_id"]) == i
                ],
            )
            for i in ids
        },
    }
