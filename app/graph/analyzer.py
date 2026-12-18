from app.graph.detectors import detect_shared_ips, detect_shared_devices, detect_suspicious_clusters

def analyze_graph(graph, incident_id):
    ips = detect_shared_ips(graph)
    devices = detect_shared_devices(graph)
    clusters = detect_suspicious_clusters(graph)
    evidence = sorted({e for item in ips + devices + clusters for e in item["evidence_event_ids"]})
    accounts = sorted({a for item in ips + devices for a in item["accounts"]})
    relation_count = len(ips) + len(devices)
    indicator = "HIGH" if relation_count >= 2 and clusters else (
        "MEDIUM" if relation_count or clusters else "LOW"
    )
    findings = []
    for item in ips:
        findings.append({
            "finding_type": "SHARED_IP",
            "description": f"Accounts {', '.join(item['accounts'])} share IP {item['entity_id']}.",
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
        })
    for item in devices:
        findings.append({
            "finding_type": "SHARED_DEVICE",
            "description": f"Accounts {', '.join(item['accounts'])} share device {item['entity_id']}.",
            "entity": item["entity_id"],
            "evidence_event_ids": item["evidence_event_ids"],
        })
    return {
        "agent": "Graph Intelligence Analyst",
        "incident_id": incident_id,
        "connected_accounts": accounts,
        "shared_ips": ips,
        "shared_devices": devices,
        "suspicious_clusters": clusters,
        "relationships_found": relation_count,
        "coordination_indicator": indicator,
        "evidence_event_ids": evidence,
        "findings": findings,
        "finding": f"Found {len(ips)} shared IP relationship(s), {len(devices)} shared device relationship(s), and {len(clusters)} suspicious cluster(s).",
        "recommendation": "Corroborate these links with cyber and financial evidence; shared infrastructure alone is not proof of fraud.",
    }
