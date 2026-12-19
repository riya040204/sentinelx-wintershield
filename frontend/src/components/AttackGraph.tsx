import { useEffect, useMemo, useState, useRef } from "react";
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  UserRound,
  Monitor,
  Globe,
  Cloud,
  Wallet,
  HeartHandshake,
  Landmark,
  ReceiptText,
} from "lucide-react";
import type { GraphEdge, GraphNode, GraphPayload } from "../api";

const ENTITY_ORDER = [
  "USER",
  "DONOR",
  "DEVICE",
  "IP_ADDRESS",
  "CLOUD_RESOURCE",
  "TRANSACTION",
  "CAMPAIGN",
  "RECIPIENT",
];

const ENTITY_COLORS: Record<string, string> = {
  USER: "#38bdf8",
  DONOR: "#22d3ee",
  DEVICE: "#2dd4bf",
  IP_ADDRESS: "#f59e0b",
  CLOUD_RESOURCE: "#a78bfa",
  TRANSACTION: "#f472b6",
  CAMPAIGN: "#4ade80",
  RECIPIENT: "#fb7185",
};

const ENTITY_LABELS: Record<string, string> = {
  USER: "Account",
  DONOR: "Donor",
  DEVICE: "Device",
  IP_ADDRESS: "IP address",
  CLOUD_RESOURCE: "Cloud resource",
  TRANSACTION: "Transaction",
  CAMPAIGN: "Campaign",
  RECIPIENT: "Recipient",
};

type Props = {
  graph: GraphPayload | null;
  compact?: boolean;
  selectedNodeId?: string | null;
  onNodeSelect?: (node: GraphNode) => void;
  onEdgeSelect?: (edge: GraphEdge) => void;
};

export default function AttackGraph({
  graph,
  compact = false,
  selectedNodeId,
  onNodeSelect,
  onEdgeSelect,
}: Props) {
  const canvas = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const availableTypes = useMemo(() => {
    const present = new Set(
      (graph?.nodes ?? []).map((node) => node.entity_type),
    );
    return ENTITY_ORDER.filter((type) => present.has(type));
  }, [graph]);

  const [visibleTypes, setVisibleTypes] = useState<string[]>(availableTypes);

  useEffect(() => {
    setVisibleTypes(availableTypes);
  }, [availableTypes]);

  useEffect(() => {
    if (!canvas.current) return;
    const observer = new ResizeObserver(([entry]) =>
      setWidth(Math.round(entry.contentRect.width)),
    );
    observer.observe(canvas.current);
    return () => observer.disconnect();
  }, [!!visibleTypes.length]);
  const typeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const node of graph?.nodes ?? []) {
      counts.set(node.entity_type, (counts.get(node.entity_type) ?? 0) + 1);
    }
    return counts;
  }, [graph]);

  const { nodes, edges } = useMemo(() => {
    const enabled = new Set(visibleTypes);
    let visibleNodes = (graph?.nodes ?? []).filter((node) =>
      enabled.has(node.entity_type),
    );
    if (compact && visibleNodes.length) {
      const neighbours = new Map(
        visibleNodes.map((n) => [n.id, new Set<string>()]),
      );
      for (const e of graph?.edges ?? []) {
        neighbours.get(e.source)?.add(e.target);
        neighbours.get(e.target)?.add(e.source);
      }
      const center = visibleNodes.reduce((a, b) =>
        (neighbours.get(b.id)?.size ?? 0) > (neighbours.get(a.id)?.size ?? 0)
          ? b
          : a,
      );
      const nearby = neighbours.get(center.id);
      visibleNodes = [
        center,
        ...visibleNodes
          .filter((n) => n !== center && nearby?.has(n.id))
          .slice(0, 6),
      ];
    }
    const visibleIds = new Set(visibleNodes.map((node) => node.id));
    const rowCounters = new Map<string, number>();

    const flowNodes: Node[] = visibleNodes.map((node, index) => {
      const order = ENTITY_ORDER.indexOf(node.entity_type);
      const column = availableTypes
        .filter((t) => enabled.has(t))
        .indexOf(node.entity_type);
      const row = rowCounters.get(node.entity_type) ?? 0;
      rowCounters.set(node.entity_type, row + 1);
      const color = ENTITY_COLORS[node.entity_type] ?? "#64748b";
      const isSelected = node.id === selectedNodeId;

      const angle =
        ((index - 1 + (visibleNodes.length === 5 ? 0.5 : 0)) * Math.PI * 2) /
        Math.max(1, visibleNodes.length - 1);
      const Icon =
        [
          UserRound,
          HeartHandshake,
          Monitor,
          Globe,
          Cloud,
          ReceiptText,
          Landmark,
          Wallet,
        ][order] ?? UserRound;
      if (compact)
        return {
          id: node.id,
          type: "default",
          position: index
            ? { x: 170 * Math.cos(angle), y: 102 * Math.sin(angle) }
            : { x: 0, y: 0 },
          selected: isSelected,
          ariaLabel: node.entity_type + " " + node.entity_id,
          data: {
            label: (
              <div className="orb" style={{ color }} title={node.entity_id}>
                <Icon size={19} />
                <span>{node.entity_id}</span>
              </div>
            ),
          },
          style: {
            width: 42,
            height: 42,
            borderRadius: "50%",
            background: "#132439",
            padding: 0,
            border: "1.5px solid " + (isSelected ? "white" : color),
          },
        };
      return {
        id: node.id,
        type: "default",
        position: { x: 40 + column * 230, y: 40 + row * 104 },
        selected: isSelected,
        data: {
          entityType: node.entity_type,
          label: (
            <div className="flow-node-label">
              <span className="flow-node-type">
                {ENTITY_LABELS[node.entity_type] ?? node.entity_type}
              </span>
              <strong>{node.entity_id}</strong>
            </div>
          ),
        },
        style: {
          background: isSelected
            ? "#123243"
            : node.suspicious
              ? "#2a1717"
              : "#111a26",
          color: "#e6edf6",
          border: `1px solid ${isSelected ? "#22d3ee" : color}`,
          borderRadius: 8,
          fontSize: 11,
          minWidth: 176,
          maxWidth: 196,
          padding: 7,
        },
      };
    });

    const flowEdges: Edge[] = (graph?.edges ?? [])
      .filter(
        (edge) => visibleIds.has(edge.source) && visibleIds.has(edge.target),
      )
      .map((edge) => {
        const connected =
          selectedNodeId === edge.id ||
          selectedNodeId === edge.source ||
          selectedNodeId === edge.target;
        return {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          label: compact ? undefined : edge.relationship,
          ariaLabel: edge.relationship,
          type: compact ? "straight" : "smoothstep",
          selected: connected,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: connected ? "#22d3ee" : "#5c7188",
          },
          style: {
            stroke: connected ? "#22d3ee" : "#5c7188",
            strokeWidth: connected ? 2 : 1.2,
          },
          labelStyle: { fill: connected ? "#a5f3fc" : "#9fb0c3", fontSize: 10 },
          labelBgStyle: { fill: "#0e1620", fillOpacity: 0.95 },
          labelBgPadding: [5, 3],
        };
      });

    return { nodes: flowNodes, edges: flowEdges };
  }, [graph, selectedNodeId, visibleTypes, compact, availableTypes]);

  function toggleType(type: string) {
    setVisibleTypes((current) =>
      current.includes(type)
        ? current.filter((item) => item !== type)
        : [...current, type],
    );
  }

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="empty-state compact" data-testid="graph-empty">
        <div className="empty-state-title">No graph records yet</div>
        <p>
          Ingest events and transactions, or initialize the synthetic
          demonstration, to build the incident graph from persisted source
          records.
        </p>
      </div>
    );
  }

  return (
    <div className="graph-workspace">
      {!compact && (
        <div className="graph-toolbar" data-testid="graph-filters">
          <span className="toolbar-label">Entity filters</span>
          {availableTypes.map((type) => (
            <button
              key={type}
              type="button"
              className={`filter-chip ${visibleTypes.includes(type) ? "active" : ""}`}
              aria-pressed={visibleTypes.includes(type)}
              onClick={() => toggleType(type)}
            >
              <span
                className="legend-dot"
                style={{ background: ENTITY_COLORS[type] }}
              />
              {ENTITY_LABELS[type] ?? type}
              <span className="chip-count">{typeCounts.get(type) ?? 0}</span>
            </button>
          ))}
        </div>
      )}

      {visibleTypes.length === 0 ? (
        <div className="empty-state compact" data-testid="graph-filter-empty">
          <div className="empty-state-title">All entity types are hidden</div>
          <p>Enable at least one entity filter to display the graph.</p>
        </div>
      ) : (
        <div
          className="graph-canvas"
          ref={canvas}
          data-testid="attack-graph"
          onKeyDownCapture={(event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            const element = (event.target as Element).closest(
              ".react-flow__edge,.react-flow__node",
            );
            if (!element) return;
            const id = element.getAttribute("data-id");
            const edge = graph.edges.find((edge) => edge.id === id);
            const node = graph.nodes.find((node) => node.id === id);
            if (edge) onEdgeSelect?.(edge);
            if (node) onNodeSelect?.(node);
            event.preventDefault();
          }}
        >
          <ReactFlow
            key={width + "-" + visibleTypes.join(",")}
            zoomOnScroll={!compact}
            preventScrolling={!compact}
            nodes={nodes}
            edges={edges}
            fitView
            fitViewOptions={{ padding: compact ? 0.55 : 0.12 }}
            nodesDraggable={false}
            minZoom={0.2}
            maxZoom={compact ? 1.08 : 1.8}
            nodesConnectable={false}
            proOptions={{ hideAttribution: true }}
            onNodeClick={(_, node) => {
              const original = graph.nodes.find((item) => item.id === node.id);
              if (original && onNodeSelect) onNodeSelect(original);
            }}
            onEdgeClick={(_, edge) => {
              const original = graph.edges.find((item) => item.id === edge.id);
              if (original && onEdgeSelect) onEdgeSelect(original);
            }}
          >
            <Background color="#263344" gap={20} size={1} />
            <Controls showInteractive={false} />
            {!compact && (
              <MiniMap
                nodeColor={(node) => {
                  const type = String(
                    (node.data as { entityType?: string }).entityType ?? "",
                  );
                  return ENTITY_COLORS[type] ?? "#64748b";
                }}
                maskColor="rgba(8, 14, 22, 0.76)"
                pannable
                zoomable
              />
            )}
          </ReactFlow>
        </div>
      )}

      {compact ? (
        <p>Select a node or link to inspect this neighborhood.</p>
      ) : (
        <div className="graph-legend" data-testid="graph-legend">
          <span className="toolbar-label">Legend</span>
          {ENTITY_ORDER.map((type) => (
            <span key={type} className="legend-item">
              <span
                className="legend-dot"
                style={{ background: ENTITY_COLORS[type] }}
              />
              {ENTITY_LABELS[type] ?? type}
            </span>
          ))}
          <span className="legend-item legend-note">
            Lines are evidence-backed associations, not proven attack paths.
          </span>
        </div>
      )}
    </div>
  );
}
