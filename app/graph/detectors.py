from collections import defaultdict
import networkx as nx

def detect_shared_entities(graph: nx.MultiGraph, entity_type: str):
    account_map = defaultdict(set)
    for node, attrs in graph.nodes(data=True):
        if attrs.get("entity_type") != entity_type:
            continue
        for neighbor in graph.neighbors(node):
            if graph.nodes[neighbor].get("entity_type") == "USER":
                account_map[node].add(neighbor)
    results = []
    for node, users in account_map.items():
        if len(users) < 2:
            continue
        evidence = set()
        for user in users:
            for edge in graph.get_edge_data(user, node, default={}).values():
                event_id = edge.get("evidence_event_id")
                if event_id:
                    evidence.add(event_id)
        results.append({
            "entity_type": entity_type,
            "entity_id": graph.nodes[node]["entity_id"],
            "accounts": sorted(graph.nodes[u]["entity_id"] for u in users),
            "evidence_event_ids": sorted(evidence),
        })
    return results

def detect_shared_ips(graph):
    return detect_shared_entities(graph, "IP_ADDRESS")

def detect_shared_devices(graph):
    return detect_shared_entities(graph, "DEVICE")

def detect_suspicious_clusters(graph):
    simple = nx.Graph(graph)
    clusters = []
    for component in nx.connected_components(simple):
        suspicious_users = [
            n for n in component
            if graph.nodes[n].get("entity_type") == "USER"
            and graph.nodes[n].get("suspicious")
        ]
        if len(suspicious_users) < 2:
            continue
        evidence = set()
        for u, v in simple.subgraph(component).edges():
            for attrs in graph.get_edge_data(u, v, default={}).values():
                if attrs.get("evidence_event_id"):
                    evidence.add(attrs["evidence_event_id"])
        clusters.append({
            "accounts": sorted(graph.nodes[n]["entity_id"] for n in suspicious_users),
            "entity_nodes": sorted(component),
            "evidence_event_ids": sorted(evidence),
        })
    return clusters
