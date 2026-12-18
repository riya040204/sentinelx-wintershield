import React, { useEffect, useMemo, useState } from "react";
import ReactFlow, { Background, Controls, MiniMap } from "reactflow";
import "reactflow/dist/style.css";

const colors = {
  USER: "#ef4444", DEVICE: "#06b6d4", IP_ADDRESS: "#f59e0b",
  CLOUD_RESOURCE: "#8b5cf6", TRANSACTION: "#22c55e"
};

export default function GraphVisualization({
  incidentId = "SX-001",
  apiBaseUrl = "http://127.0.0.1:8000"
}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    fetch(`${apiBaseUrl}/api/graph/${encodeURIComponent(incidentId)}`)
      .then(r => { if (!r.ok) throw new Error(`API error ${r.status}`); return r.json(); })
      .then(json => { if (active) setData(json); })
      .catch(e => { if (active) setError(e.message); });
    return () => { active = false; };
  }, [incidentId, apiBaseUrl]);

  const nodes = useMemo(() => (data?.nodes || []).map((n, i) => {
    const angle = 2 * Math.PI * i / Math.max(data.nodes.length, 1);
    const radius = Math.max(150, data.nodes.length * 22);
    const color = colors[n.entity_type] || "#64748b";
    return {
      id: n.id,
      position: { x: 350 + radius * Math.cos(angle), y: 240 + radius * Math.sin(angle) },
      data: { label: `${n.entity_type}: ${n.entity_id}` },
      style: { background: "#101c31", color: "#e5f3ff", border: `1px solid ${color}`,
               borderRadius: 10, padding: 12, width: 190, fontSize: 12 }
    };
  }), [data]);

  const edges = useMemo(() => (data?.edges || []).map(e => ({
    id: e.id, source: e.source, target: e.target, label: e.relationship,
    title: `Evidence: ${e.evidence_event_id || "not supplied"}`,
    style: { stroke: "#38bdf8", strokeWidth: 1.7 },
    labelStyle: { fill: "#cbd5e1", fontSize: 10 }
  })), [data]);

  if (error) return <p role="alert">Graph unavailable: {error}</p>;
  if (!data) return <p>Loading graph intelligence…</p>;

  return (
    <section style={{ width: "100%", height: 560, background: "#071426", borderRadius: 12 }}>
      <div style={{ color: "#e2e8f0", padding: 12, fontWeight: 600 }}>
        Attack relationship graph — {incidentId}
      </div>
      <div style={{ height: 510 }}>
        <ReactFlow nodes={nodes} edges={edges} fitView>
          <Background color="#1e3a5f" gap={20} />
          <MiniMap />
          <Controls />
        </ReactFlow>
      </div>
    </section>
  );
}
