from app.graph.detectors import (
    detect_shared_ips,
    detect_shared_devices,
    detect_shared_campaigns,
    detect_shared_recipients,
    detect_suspicious_clusters,
)


def analyze_graph(graph, incident_id, source="unknown", events_analyzed=0, transactions_analyzed=0):
    ips = detect_shared_ips(graph)
    devices = detect_shared_devices(graph)
    campaigns = detect_shared_campaigns(graph)
    recipients = detect_shared_recipients(graph)
    clusters = detect_suspicious_clusters(graph)

    all_groups = ips + devices + campaigns + recipients + clusters
    evidence = sorted({e for item in all_groups for e in item.get("evidence_event_ids", [])})
    accounts = sorted({a for item in ips + devices for a in item.get("accounts", [])})
    relation_count = len(ips) + len(devices) + len(campaigns) + len(recipients)

    if relation_count >= 2 and clusters:
        indicator = "HIGH"
    elif relation_count or clusters:
        indicator = "MEDIUM"
    else:
        indicator = "LOW"

    findings = []
    for item in ips:
        findings.append({
            "finding_type": "SHARED_IP",
            "description": f"Accounts {', '.join(item['accounts'])} share IP {item['entity_id']}.",
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
            "timestamps": item.get("timestamps", []),
        })
    for item in devices:
        findings.append({
            "finding_type": "SHARED_DEVICE",
            "description": f"Accounts {', '.join(item['accounts'])} share device {item['entity_id']}.",
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
            "timestamps": item.get("timestamps", []),
        })
    for item in campaigns:
        findings.append({
            "finding_type": "SHARED_CAMPAIGN",
            "description": (
                f"Campaign {item['entity_id']} appears in {item['transaction_count']} "
                f"financial transaction(s) for this incident."
            ),
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
            "timestamps": item.get("timestamps", []),
        })
    for item in recipients:
        findings.append({
            "finding_type": "SHARED_RECIPIENT",
            "description": (
                f"Recipient {item['entity_id']} appears in {item['transaction_count']} "
                f"financial transaction(s) for this incident."
            ),
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
            "timestamps": item.get("timestamps", []),
        })

    return {
        "agent": "Graph Intelligence Analyst",
        "incident_id": incident_id,
        "graph_source": source,
        "events_analyzed": events_analyzed,
        "transactions_analyzed": transactions_analyzed,
        "connected_accounts": accounts,
        "shared_ips": ips,
        "shared_devices": devices,
        "shared_campaigns": campaigns,
        "shared_recipients": recipients,
        "suspicious_clusters": clusters,
        "relationships_found": relation_count,
        "coordination_indicator": indicator,
        "evidence_event_ids": evidence,
        "findings": findings,
        "finding": (
            f"Found {len(ips)} shared IP relationship(s), {len(devices)} shared device "
            f"relationship(s), {len(campaigns)} shared campaign relationship(s), "
            f"{len(recipients)} shared recipient relationship(s), and "
            f"{len(clusters)} suspicious cluster(s)."
        ),
        "recommendation": (
            "Corroborate these links with cyber and financial evidence; shared "
            "infrastructure or payment destinations alone are not proof of fraud."
        ),
    }
