"""Incident-scoped graph services backed by persisted records."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from app.graph.analyzer import analyze_graph
from app.graph.builder import build_graph
from app.models.schemas import EventRecord

DATA_FILE = Path(__file__).resolve().parents[2] / "data" / "sample_events.json"


def load_sample_events() -> list[dict[str, Any]]:
    with DATA_FILE.open(encoding="utf-8-sig") as f:
        return json.load(f)


def _get_db():
    # Lazy import avoids circular dependency at app startup.
    from app.main import db
    return db


def _first(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if record.get(key) not in (None, ""):
            return record[key]
    return None


def _as_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def normalize_event(raw: dict[str, Any], incident_id: str) -> EventRecord | None:
    event_id = _first(raw, "event_id", "eventID", "id")
    event_type = _first(raw, "event_type", "type", "eventName")
    if not event_id or not event_type:
        return None
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    return EventRecord(
        event_id=str(event_id),
        incident_id=incident_id,
        event_type=str(event_type),
        timestamp=_first(raw, "timestamp", "eventTime"),
        user_id=_first(raw, "user_id", "actor_id", "principalId"),
        device_id=_first(raw, "device_id", "deviceId"),
        ip_address=_first(raw, "ip_address", "source_ip", "sourceIPAddress"),
        cloud_resource_id=_first(raw, "cloud_resource_id", "resource_id"),
        transaction_id=_first(raw, "transaction_id"),
        recipient_id=_first(raw, "recipient_id"),
        donor_id=_first(raw, "donor_id"),
        campaign_id=_first(raw, "campaign_id"),
        amount=_as_float(raw.get("amount")),
        currency=raw.get("currency"),
        status=raw.get("status"),
        suspicious=bool(raw.get("suspicious", False)),
        source=raw.get("source") or "event",
        metadata=metadata,
    )


def normalize_transaction(raw: dict[str, Any], incident_id: str) -> EventRecord | None:
    tx_id = _first(raw, "transaction_id", "id")
    if not tx_id:
        return None
    tx_id = str(tx_id)
    tx_type = str(raw.get("type") or "transaction")
    metadata = dict(raw)
    metadata.setdefault("source", "financial")
    return EventRecord(
        event_id=f"FIN-{tx_id}",
        incident_id=incident_id,
        event_type=f"financial_{tx_type}",
        timestamp=raw.get("timestamp"),
        transaction_id=tx_id,
        recipient_id=_first(raw, "recipient_id"),
        donor_id=_first(raw, "donor_id"),
        campaign_id=_first(raw, "campaign_id"),
        amount=_as_float(raw.get("amount")),
        currency=raw.get("currency"),
        status=raw.get("status"),
        source="financial",
        metadata=metadata,
    )


def _filter_same_incident(records: list[dict[str, Any]], incident_id: str) -> list[dict[str, Any]]:
    out = []
    for record in records:
        record_incident = record.get("incident_id")
        if record_incident and str(record_incident) != incident_id:
            continue
        out.append(record)
    return out


def load_incident_records(
    incident_id: str,
    events: list[dict[str, Any]] | None = None,
    transactions: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    if events is None and transactions is None:
        db = None
        try:
            db = _get_db()
        except (ImportError, RuntimeError):
            db = None
        raw_events = db.get_security_events(incident_id) if db else []
        raw_transactions = db.get_financial_transactions(incident_id) if db else []
        source = "database"

        allow_fallback = os.getenv("SENTINELX_GRAPH_ALLOW_SAMPLE_FALLBACK", "1") == "1"
        if not raw_events and not raw_transactions and allow_fallback:
            sample_events = _filter_same_incident(load_sample_events(), incident_id)
            if sample_events:
                raw_events = sample_events
                source = "sample_fallback"
    else:
        raw_events = list(events or [])
        raw_transactions = list(transactions or [])
        source = "provided_snapshot"

    raw_events = _filter_same_incident(raw_events, incident_id)
    raw_transactions = _filter_same_incident(raw_transactions, incident_id)
    return raw_events, raw_transactions, {
        "source": source,
        "event_count": len(raw_events),
        "transaction_count": len(raw_transactions),
    }


def graph_for_incident_detailed(
    incident_id: str,
    events: list[dict[str, Any]] | None = None,
    transactions: list[dict[str, Any]] | None = None,
) -> tuple[list[EventRecord], Any, dict[str, Any]]:
    raw_events, raw_transactions, meta = load_incident_records(incident_id, events, transactions)

    records: list[EventRecord] = []
    for raw in raw_events:
        record = normalize_event(raw, incident_id)
        if record:
            records.append(record)
    for raw in raw_transactions:
        record = normalize_transaction(raw, incident_id)
        if record:
            records.append(record)

    graph = build_graph(records)
    meta = {
        **meta,
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "normalized_records": len(records),
    }
    return records, graph, meta


def graph_for_incident(
    incident_id: str,
    events: list[dict[str, Any]] | None = None,
    transactions: list[dict[str, Any]] | None = None,
):
    """Backward-compatible 2-tuple API."""
    records, graph, _ = graph_for_incident_detailed(incident_id, events, transactions)
    return records, graph


def serialize_graph(graph):
    nodes = [{"id": n, **attrs} for n, attrs in graph.nodes(data=True)]
    edges = []
    for source, target, key, attrs in graph.edges(keys=True, data=True):
        # Graph identifiers are authoritative; evidence attributes are spread
        # first so a metadata key can never overwrite source/target/id.
        edges.append({
            **attrs,
            "id": f"{source}|{target}|{key}",
            "source": source,
            "target": target,
        })
    return {"nodes": nodes, "edges": edges}


def incident_analysis(
    incident_id: str,
    events: list[dict[str, Any]] | None = None,
    transactions: list[dict[str, Any]] | None = None,
):
    records, graph, meta = graph_for_incident_detailed(incident_id, events, transactions)
    result = analyze_graph(
        graph,
        incident_id,
        source=meta["source"],
        events_analyzed=meta["event_count"],
        transactions_analyzed=meta["transaction_count"],
    )
    result["graph_nodes"] = meta["nodes"]
    result["graph_edges"] = meta["edges"]
    return result
