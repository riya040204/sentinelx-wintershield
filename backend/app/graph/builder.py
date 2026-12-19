"""Graph construction from incident-scoped evidence.

Only fields explicitly present in a source event/transaction create nodes or
edges. No inferred or fabricated relationships are generated here.
"""
from __future__ import annotations

from typing import Any

import networkx as nx

from app.models.schemas import EventRecord

ENTITY_FIELDS = {
    "USER": "user_id",
    "DEVICE": "device_id",
    "IP_ADDRESS": "ip_address",
    "CLOUD_RESOURCE": "cloud_resource_id",
    "TRANSACTION": "transaction_id",
    "CAMPAIGN": "campaign_id",
    "RECIPIENT": "recipient_id",
    "DONOR": "donor_id",
}


def _evidence_id(record: EventRecord) -> str:
    return record.event_id


def _edge_evidence(record: EventRecord) -> dict[str, Any]:
    evidence_id = _evidence_id(record)
    return {
        "evidence_event_id": evidence_id,
        "evidence_event_ids": [evidence_id],
        "incident_id": record.incident_id,
        "timestamp": record.timestamp,
        "evidence_source": record.source or "event",
    }


def _ensure_node(graph: nx.MultiGraph, node: str, kind: str, value: str, record: EventRecord) -> None:
    evidence_id = _evidence_id(record)
    if graph.has_node(node):
        attrs = graph.nodes[node]
        attrs["suspicious"] = bool(attrs.get("suspicious")) or bool(record.suspicious)
        ids = list(attrs.get("evidence_event_ids", []))
        if evidence_id not in ids:
            ids.append(evidence_id)
        attrs["evidence_event_ids"] = ids
        timestamps = list(attrs.get("timestamps", []))
        if record.timestamp and record.timestamp not in timestamps:
            timestamps.append(record.timestamp)
        if timestamps:
            attrs["timestamps"] = sorted(timestamps)
            attrs["first_seen"] = min(timestamps)
            attrs["last_seen"] = max(timestamps)
    else:
        graph.add_node(
            node,
            entity_type=kind,
            entity_id=value,
            label=value,
            suspicious=bool(record.suspicious),
            incident_id=record.incident_id,
            evidence_event_ids=[evidence_id],
            timestamps=[record.timestamp] if record.timestamp else [],
            **({"first_seen": record.timestamp, "last_seen": record.timestamp} if record.timestamp else {}),
        )


def build_graph(records: list[EventRecord]) -> nx.MultiGraph:
    graph = nx.MultiGraph()
    for record in records:
        entities: dict[str, str] = {}
        for kind, field in ENTITY_FIELDS.items():
            value = getattr(record, field, None)
            if value in (None, ""):
                continue
            value = str(value)
            node = f"{kind}:{value}"
            entities[kind] = node
            _ensure_node(graph, node, kind, value, record)

        evidence = _edge_evidence(record)
        user = entities.get("USER")

        # Authentication / cloud event relationships.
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
                    graph.add_edge(user, target, relationship=relation, **evidence)

        if entities.get("DEVICE") and entities.get("IP_ADDRESS"):
            graph.add_edge(
                entities["DEVICE"],
                entities["IP_ADDRESS"],
                relationship="CONNECTED_TO",
                **evidence,
            )

        # Financial transaction relationships. Each edge is backed by the
        # transaction's own evidence ID and timestamp.
        tx = entities.get("TRANSACTION")
        if tx:
            donor = entities.get("DONOR")
            campaign = entities.get("CAMPAIGN")
            recipient = entities.get("RECIPIENT")
            if donor:
                graph.add_edge(donor, tx, relationship="DONATED", **evidence)
            if campaign:
                graph.add_edge(tx, campaign, relationship="FOR_CAMPAIGN", **evidence)
            if recipient:
                graph.add_edge(tx, recipient, relationship="PAID_TO", **evidence)
            if user and recipient == user:
                # Preserve linkage for records where recipient is the same
                # authenticated account already present in the event graph.
                graph.add_edge(tx, user, relationship="RECEIVED_BY", **evidence)

    return graph
