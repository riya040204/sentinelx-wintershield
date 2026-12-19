import json
from pathlib import Path
from app.models.schemas import EventRecord
from app.graph.builder import build_graph
from app.graph.analyzer import analyze_graph

DATA_FILE = Path(__file__).resolve().parents[2] / "data" / "sample_events.json"

def load_sample_events():
    with DATA_FILE.open(encoding="utf-8-sig") as f:
        return [EventRecord.model_validate(x) for x in json.load(f)]

def graph_for_incident(incident_id, events=None):
    records = events if events is not None else load_sample_events()
    selected = [e for e in records if e.incident_id == incident_id]
    return selected, build_graph(selected)

def serialize_graph(graph):
    nodes = [{"id": n, **attrs} for n, attrs in graph.nodes(data=True)]
    edges = []
    for source, target, key, attrs in graph.edges(keys=True, data=True):
        edges.append({"id": f"{source}|{target}|{key}", "source": source, "target": target, **attrs})
    return {"nodes": nodes, "edges": edges}

def incident_analysis(incident_id, events=None):
    selected, graph = graph_for_incident(incident_id, events)
    result = analyze_graph(graph, incident_id)
    result["events_analyzed"] = len(selected)
    return result

