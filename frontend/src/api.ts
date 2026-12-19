const BASE = import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";

export type JsonRecord = Record<string, unknown>;

export async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const detail = data && typeof data === "object" ? (data as JsonRecord).detail : null;
    const message = data && typeof data === "object" ? (data as JsonRecord).message : null;
    const raw = detail ?? message ?? `Request failed (${res.status})`;
    throw new Error(typeof raw === "string" ? raw : JSON.stringify(raw));
  }
  return data as T;
}

export type IncidentCounts = {
  events: number;
  transactions: number;
  evidence: number;
  investigations: number;
};

export type IncidentSummary = {
  incident_id: string;
  title?: string;
  status: string;
  created_at: string;
  updated_at: string;
  source_revision?: number;
  investigation_needed?: number | boolean;
  metadata?: JsonRecord;
  metadata_json?: string;
  counts?: IncidentCounts;
};

export type IncidentDetail = {
  incident: IncidentSummary;
  counts: IncidentCounts;
  latest_investigation: Investigation | null;
};

export type AgentFinding = {
  finding_id?: string;
  title?: string;
  type?: string;
  finding_type?: string;
  description: string;
  evidence_ids?: string[];
  transaction_ids?: string[];
  evidence_event_ids?: string[];
  confidence?: number;
  risk_level?: string;
  entity?: string;
  timestamps?: string[];
  evidence?: JsonRecord;
};

export type CyberAnalysis = {
  incident_id?: string;
  agent?: string;
  risk_score?: number;
  findings: AgentFinding[];
  potentially_exposed_amount?: number;
  recommended_actions?: string[];
};

export type FinancialSummary = {
  total_transactions_analyzed?: number;
  suspicious_transaction_count?: number;
  suspicious_donation_amount?: number;
  suspicious_payout_amount?: number;
  pending_review_amount?: number;
  potentially_exposed_funds?: number;
  exposure_note?: string;
};

export type FinancialAnalysis = {
  agent?: string;
  version?: string;
  summary?: FinancialSummary;
  risk_score?: number;
  risk_score_note?: string;
  risk_level?: string;
  findings: AgentFinding[];
  suspicious_transaction_ids?: string[];
};

export type GraphRelationship = {
  entity_type?: string;
  entity_id: string;
  accounts?: string[];
  transaction_ids?: string[];
  transaction_count?: number;
  donors?: string[];
  recipients?: string[];
  evidence_event_ids: string[];
  timestamps?: string[];
};

export type SuspiciousCluster = {
  accounts?: string[];
  entity_nodes?: string[];
  evidence_event_ids: string[];
  timestamps?: string[];
};

export type GraphAnalysis = {
  agent?: string;
  incident_id?: string;
  graph_source?: string;
  events_analyzed?: number;
  transactions_analyzed?: number;
  connected_accounts?: string[];
  shared_ips?: GraphRelationship[];
  shared_devices?: GraphRelationship[];
  shared_campaigns?: GraphRelationship[];
  shared_recipients?: GraphRelationship[];
  suspicious_clusters?: SuspiciousCluster[];
  relationships_found?: number;
  coordination_indicator?: string;
  evidence_event_ids?: string[];
  findings: AgentFinding[];
  finding?: string;
  recommendation?: string;
  graph_nodes?: number;
  graph_edges?: number;
};

export type SpecialistResults = {
  cyber?: CyberAnalysis;
  financial?: FinancialAnalysis;
  graph?: GraphAnalysis;
};

export type InvestigationReport = {
  incident_id?: string;
  overall_risk_score?: number;
  severity?: string;
  summary?: string;
  confirmed_observations?: string[];
  potential_attack_pattern?: string;
  evidence_ids?: string[];
  financial_exposure?: number;
  financial_exposure_currency?: string | null;
  financial_exposure_note?: string | null;
  recommended_actions?: string[];
  investigation_status?: string;
};

export type Investigation = {
  investigation_id: string;
  incident_id: string;
  status: "running" | "completed" | "failed" | "incomplete" | string;
  trigger?: string;
  snapshot_hash?: string;
  source_revision?: number | null;
  is_stale?: boolean;
  created_at: string;
  updated_at?: string;
  completed_at?: string;
  error?: string | null;
  report?: InvestigationReport | null;
  specialist_results?: SpecialistResults | null;
  input_summary?: { event_count: number; transaction_count: number };
  evidence_count?: number;
};

export type InvestigationRunResult = {
  status: string;
  investigation?: Investigation;
  follow_up?: InvestigationRunResult;
  [key: string]: unknown;
};

export type IngestResult = {
  incident_id: string;
  inserted: number;
  duplicates: number;
  investigation?: InvestigationRunResult | null;
};

export type ResponseAction = {
  action_id: string;
  investigation_id: string;
  incident_id: string;
  recommendation: string;
  action_type: string;
  status: string;
  actor?: string | null;
  reason?: string | null;
  outcome?: string | null;
  created_at: string;
  updated_at: string;
};

export type SecurityEvent = {
  event_id: string;
  incident_id: string;
  event_type: string;
  timestamp?: string;
  user_id?: string;
  device_id?: string;
  ip_address?: string;
  cloud_resource_id?: string;
  transaction_id?: string;
  recipient_id?: string;
  donor_id?: string;
  campaign_id?: string;
  amount?: number;
  currency?: string;
  success?: boolean | null;
  suspicious?: boolean;
  source?: string;
  synthetic?: boolean;
  metadata?: JsonRecord;
  [key: string]: unknown;
};

export type Transaction = {
  transaction_id: string;
  incident_id: string;
  type: string;
  amount: number;
  currency?: string;
  donor_id?: string;
  campaign_id?: string;
  recipient_id?: string;
  timestamp?: string;
  status?: string;
  synthetic?: boolean;
  metadata?: JsonRecord;
  [key: string]: unknown;
};

export type Evidence = {
  id?: number;
  evidence_id: string;
  incident_id: string;
  source: string;
  event_type: string;
  description: string;
  timestamp?: string;
  created_at?: string;
  synthetic?: boolean;
  metadata?: JsonRecord;
};

export type AuditEntry = {
  audit_id: string;
  incident_id?: string;
  investigation_id?: string;
  action_id?: string;
  event_type: string;
  actor?: string | null;
  details?: JsonRecord;
  created_at: string;
};

export type GraphNode = {
  id: string;
  entity_type: string;
  entity_id: string;
  label: string;
  suspicious?: boolean;
  evidence_event_ids?: string[];
  timestamps?: string[];
  first_seen?: string;
  last_seen?: string;
  incident_id?: string;
};

export type GraphEdge = {
  id: string;
  source: string;
  target: string;
  relationship: string;
  evidence_event_id?: string;
  evidence_event_ids?: string[];
  evidence_source?: string;
  timestamp?: string;
  incident_id?: string;
};

export type GraphPayload = {
  incident_id: string;
  source: string;
  event_count: number;
  transaction_count: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
};

export type GraphConnections = {
  incident_id: string;
  source: string;
  shared_ips: GraphRelationship[];
  shared_devices: GraphRelationship[];
  shared_campaigns: GraphRelationship[];
  shared_recipients: GraphRelationship[];
};

export type GraphClusters = {
  incident_id: string;
  source: string;
  clusters: SuspiciousCluster[];
};

export type DemoResult = {
  incident_id: string;
  title: string;
  synthetic: boolean;
  note: string;
  events: { inserted: number; duplicates: number };
  transactions: { inserted: number; duplicates: number };
  investigation: {
    investigation_id: string | null;
    status: string | null;
    is_stale?: boolean;
    severity: string | null;
    overall_risk_score: number | null;
    financial_exposure: number | null;
    financial_exposure_currency: string | null;
    financial_exposure_note: string | null;
  };
  agent_finding_counts: Record<string, number>;
  approved_action: ResponseAction | null;
  response_actions_total: number;
  audit_entries_total: number;
  investigation_trigger_result?: string;
};

export const api = {
  health: () => req<{ status: string; project?: string }>("/health"),

  initializeDemo: () =>
    req<DemoResult>("/api/v1/demo/hope-winter/initialize", { method: "POST" }),

  listIncidents: () => req<{ incidents: IncidentSummary[] }>("/api/v1/incidents"),

  createIncident: (payload: { incident_id: string; title?: string; metadata?: JsonRecord }) =>
    req<{ incident: IncidentSummary }>("/api/v1/incidents", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getIncident: (id: string) => req<IncidentDetail>(
    `/api/v1/incidents/${encodeURIComponent(id)}`
  ),

  ingestEvents: (
    id: string,
    payload: { source?: string; auto_investigate: boolean; events: JsonRecord[] }
  ) =>
    req<IngestResult>(`/api/v1/incidents/${encodeURIComponent(id)}/events`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  ingestTransactions: (
    id: string,
    payload: { source?: string; auto_investigate: boolean; transactions: JsonRecord[] }
  ) =>
    req<IngestResult>(`/api/v1/incidents/${encodeURIComponent(id)}/transactions`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listEvents: (id: string) =>
    req<{ incident_id: string; events: SecurityEvent[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/events`
    ),

  listTransactions: (id: string) =>
    req<{ incident_id: string; transactions: Transaction[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/transactions`
    ),

  runInvestigation: (id: string, payload: { trigger?: string; force?: boolean }) =>
    req<InvestigationRunResult>(
      `/api/v1/incidents/${encodeURIComponent(id)}/investigate`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  listInvestigations: (id: string) =>
    req<{ incident_id: string; investigations: Investigation[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/investigations`
    ),

  latestInvestigation: (id: string) =>
    req<{ investigation: Investigation }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/investigations/latest`
    ),

  listEvidence: (id: string) =>
    req<{ incident_id: string; evidence: Evidence[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/evidence`
    ),

  listResponseActions: (id: string) =>
    req<{ incident_id: string; response_actions: ResponseAction[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/response-actions`
    ),

  approveAction: (actionId: string, payload: { actor: string; reason?: string }) =>
    req<{ action: ResponseAction }>(
      `/api/v1/response-actions/${encodeURIComponent(actionId)}/approve`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  rejectAction: (actionId: string, payload: { actor: string; reason?: string }) =>
    req<{ action: ResponseAction }>(
      `/api/v1/response-actions/${encodeURIComponent(actionId)}/reject`,
      { method: "POST", body: JSON.stringify(payload) }
    ),

  auditLog: (id: string) =>
    req<{ incident_id: string; audit_log: AuditEntry[] }>(
      `/api/v1/incidents/${encodeURIComponent(id)}/audit`
    ),

  graph: (id: string) => req<GraphPayload>(`/api/graph/${encodeURIComponent(id)}`),

  graphAnalysis: (id: string) =>
    req<GraphAnalysis>(`/api/graph/${encodeURIComponent(id)}/analysis`),

  graphConnections: (id: string) =>
    req<GraphConnections>(`/api/graph/${encodeURIComponent(id)}/connections`),

  graphClusters: (id: string) =>
    req<GraphClusters>(`/api/graph/${encodeURIComponent(id)}/clusters`),
};
