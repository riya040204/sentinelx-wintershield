from collections import defaultdict
from typing import Any

import networkx as nx


def _entity_evidence(graph: nx.MultiGraph, node: str, users: set[str]) -> tuple[list[str], list[str]]:
    evidence: set[str] = set()
    timestamps: set[str] = set()
    for user in users:
        for edge in graph.get_edge_data(user, node, default={}).values():
            evidence.update(edge.get("evidence_event_ids") or ([edge["evidence_event_id"]] if edge.get("evidence_event_id") else []))
            if edge.get("timestamp"):
                timestamps.add(str(edge["timestamp"]))
    return sorted(evidence), sorted(timestamps)


def detect_shared_entities(graph: nx.MultiGraph, entity_type: str):
    account_map: dict[str, set[str]] = defaultdict(set)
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
        evidence, timestamps = _entity_evidence(graph, node, users)
        results.append({
            "entity_type": entity_type,
            "entity_id": graph.nodes[node]["entity_id"],
            "accounts": sorted(graph.nodes[u]["entity_id"] for u in users),
            "evidence_event_ids": evidence,
            "timestamps": timestamps,
        })
    return results


def detect_shared_ips(graph):
    return detect_shared_entities(graph, "IP_ADDRESS")


def detect_shared_devices(graph):
    return detect_shared_entities(graph, "DEVICE")


def detect_shared_transactions(graph: nx.MultiGraph, entity_type: str):
    """Detect two or more transaction records explicitly linked to one entity."""
    results = []
    for node, attrs in graph.nodes(data=True):
        if attrs.get("entity_type") != entity_type:
            continue
        transaction_nodes = [
            neighbor for neighbor in graph.neighbors(node)
            if graph.nodes[neighbor].get("entity_type") == "TRANSACTION"
        ]
        if len(transaction_nodes) < 2:
            continue
        evidence: set[str] = set()
        timestamps: set[str] = set()
        donors: set[str] = set()
        recipients: set[str] = set()
        transaction_ids: set[str] = set()
        for tx_node in transaction_nodes:
            node_attrs = graph.nodes[tx_node]
            if node_attrs.get("entity_id"):
                transaction_ids.add(str(node_attrs["entity_id"]))
            evidence.update(node_attrs.get("evidence_event_ids") or [])
            for _, _, edge_attrs in graph.edges(tx_node, data=True):
                evidence.update(edge_attrs.get("evidence_event_ids") or [])
                if edge_attrs.get("timestamp"):
                    timestamps.add(str(edge_attrs["timestamp"]))
            for neighbor in graph.neighbors(tx_node):
                neighbor_type = graph.nodes[neighbor].get("entity_type")
                if neighbor_type == "DONOR":
                    donors.add(str(graph.nodes[neighbor]["entity_id"]))
                if neighbor_type == "RECIPIENT":
                    recipients.add(str(graph.nodes[neighbor]["entity_id"]))
        results.append({
            "entity_type": entity_type,
            "entity_id": graph.nodes[node]["entity_id"],
            "transaction_ids": sorted(transaction_ids),
            "transaction_count": len(transaction_nodes),
            "donors": sorted(donors),
            "recipients": sorted(recipients),
            "evidence_event_ids": sorted(evidence),
            "timestamps": sorted(timestamps),
        })
    return results


def detect_shared_campaigns(graph):
    return detect_shared_transactions(graph, "CAMPAIGN")


def detect_shared_recipients(graph):
    return detect_shared_transactions(graph, "RECIPIENT")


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
        evidence: set[str] = set()
        timestamps: set[str] = set()
        for u, v in simple.subgraph(component).edges():
            for attrs in graph.get_edge_data(u, v, default={}).values():
                evidence.update(attrs.get("evidence_event_ids") or ([attrs["evidence_event_id"]] if attrs.get("evidence_event_id") else []))
                if attrs.get("timestamp"):
                    timestamps.add(str(attrs["timestamp"]))
        clusters.append({
            "accounts": sorted(graph.nodes[n]["entity_id"] for n in suspicious_users),
            "entity_nodes": sorted(component),
            "evidence_event_ids": sorted(evidence),
            "timestamps": sorted(timestamps),
        })
    return clusters
