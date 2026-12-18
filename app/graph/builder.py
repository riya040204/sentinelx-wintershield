import networkx as nx
from app.models.schemas import EventRecord

ENTITY_FIELDS = {
    "USER": "user_id",
    "DEVICE": "device_id",
    "IP_ADDRESS": "ip_address",
    "CLOUD_RESOURCE": "cloud_resource_id",
    "TRANSACTION": "transaction_id",
}

def build_graph(events: list[EventRecord]) -> nx.MultiGraph:
    graph = nx.MultiGraph()
    for event in events:
        entities = {}
        for kind, field in ENTITY_FIELDS.items():
            value = getattr(event, field)
            if value:
                node = f"{kind}:{value}"
                entities[kind] = node
                if graph.has_node(node):
                    graph.nodes[node]["suspicious"] |= event.suspicious
                else:
                    graph.add_node(node, entity_type=kind, entity_id=value,
                                   label=value, suspicious=event.suspicious,
                                   incident_id=event.incident_id)
        user = entities.get("USER")
        if user:
            relations = {
                "DEVICE": "ASSOCIATED_WITH",
                "IP_ADDRESS": "LOGGED_IN_FROM",
                "CLOUD_RESOURCE": "ACCESSED",
                "TRANSACTION": "INITIATED",
            }
            for kind, relation in relations.items():
                target = entities.get(kind)
                if target:
                    graph.add_edge(user, target, relationship=relation,
                                   evidence_event_id=event.event_id,
                                   incident_id=event.incident_id,
                                   timestamp=event.timestamp)
        if entities.get("DEVICE") and entities.get("IP_ADDRESS"):
            graph.add_edge(entities["DEVICE"], entities["IP_ADDRESS"],
                           relationship="CONNECTED_TO",
                           evidence_event_id=event.event_id,
                           incident_id=event.incident_id,
                           timestamp=event.timestamp)
    return graph
