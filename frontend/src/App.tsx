import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  api,
  type IncidentSummary,
  type GraphNode,
  type GraphEdge,
  type Evidence,
  type Investigation,
} from "./api";
import { lazy, Suspense } from "react";
import Relief from "./components/Relief";
const AttackGraph = lazy(() => import("./components/AttackGraph"));

import {
  LayoutDashboard,
  Snowflake,
  ScanSearch,
  ShieldAlert,
  ChartNoAxesCombined,
  Network,
  Vault,
  ShieldCheck,
  ScrollText,
  Menu,
  X,
  RefreshCw,
  Play,
  Layers3,
} from "lucide-react";
import Dashboard from "./components/Dashboard";
import { req } from "./api";
import "@fontsource-variable/inter/index.css";

const views = {
  command: "Command Center",
  incidents: "Winter Relief Campaigns",
  investigation: "Investigations",
  security: "Security Events",
  financial: "Financial Monitoring",
  graph: "Entity Graph",
  evidence: "Evidence Vault",
  response: "Response Center",
  audit: "Reports and Audit",
};
const navIcons = {
  command: LayoutDashboard,
  incidents: Snowflake,
  investigation: ScanSearch,
  security: ShieldAlert,
  financial: ChartNoAxesCombined,
  graph: Network,
  evidence: Vault,
  response: ShieldCheck,
  audit: ScrollText,
};
const agents = {
  cyber: "Cyber Threat Analyst",
  financial: "Financial Fraud Analyst",
  graph: "Graph Intelligence Analyst",
};
const agentKeys = Object.keys(agents) as Array<keyof typeof agents>;
type View = keyof typeof views;

function RiskBadge({ severity, risk }: { severity?: string; risk?: number }) {
  return (
    <span className="risk-badge">
      <span className={"pill " + severity?.toUpperCase()}>{severity}</span>{" "}
      Risk: {risk ?? "Unscored"}
    </span>
  );
}
function Details({ value }: { value: unknown }) {
  return (
    <div className="technical-details">
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </div>
  );
}
async function loadCase(id: string) {
  const [detail, events, transactions, history, evidence, actions, audit] =
    await Promise.all([
      api.getIncident(id),
      api.listEvents(id),
      api.listTransactions(id),
      api.listInvestigations(id),
      api.listEvidence(id),
      api.listResponseActions(id),
      api.auditLog(id),
    ]);
  return {
    ...detail,
    ...events,
    ...transactions,
    ...history,
    ...evidence,
    ...actions,
    ...audit,
  };
}
function Graph({ id, compact = false }: { id: string; compact?: boolean }) {
  const [data, setData] = useState<Awaited<ReturnType<typeof fetchGraph>>>();
  const [selection, select] = useState<GraphNode | GraphEdge>();
  const [error, setError] = useState("");
  function fetchGraph() {
    return Promise.all([
      api.graph(id),
      api.graphConnections(id),
      api.graphAnalysis(id),
    ]);
  }
  useEffect(() => {
    let active = true;
    fetchGraph()
      .then((result) => {
        if (active) setData(result);
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
    };
  }, [id]);
  if (!data) return <p>{error || "Loading graph…"}</p>;
  return (
    <section className={compact ? "compact-graph" : "attack-graph"}>
      <Suspense fallback="Loading graph…">
        <AttackGraph
          graph={data[0]}
          compact={compact}
          selectedNodeId={selection?.id}
          onNodeSelect={select}
          onEdgeSelect={select}
        />
      </Suspense>
      {selection && (
        <div data-testid="graph-node-detail">
          <strong>
            {"relationship" in selection
              ? selection.relationship
              : selection.entity_id}
          </strong>
          <p>
            Evidence ·{" "}
            {selection.evidence_event_ids?.join(", ") ||
              ("evidence_event_id" in selection &&
                selection.evidence_event_id) ||
              "No direct references"}
          </p>
          <details>
            <summary>Record details</summary>
            <Details value={selection} />
          </details>
        </div>
      )}
      {!compact && (
        <>
          {" "}
          {data[2].findings?.map((f, i) => (
            <p key={i} data-testid={"graph-finding-" + i}>
              {f.description}
            </p>
          ))}
          <h3>Connections</h3>
          <div data-testid="graph-connections">
            <Details value={data[1]} />
          </div>
          <details>
            <summary>Graph analysis and clusters</summary>
            <Details value={data[2]} />
          </details>
        </>
      )}
    </section>
  );
}
function Report({ run }: { run?: Investigation | null }) {
  const r = run?.report;
  return (
    <>
      <section className="lead-report" data-testid="lead-report">
        <h3>Lead Investigator</h3>
        <RiskBadge severity={r?.severity} risk={r?.overall_risk_score} />
        <p data-testid="report-summary">
          {r?.summary || run?.error || "No report available yet."}
        </p>
        <p>{r?.potential_attack_pattern}</p>
        <p>
          Financial exposure · {r?.financial_exposure ?? "Unknown"}{" "}
          {r?.financial_exposure_currency} {r?.financial_exposure_note}
        </p>
        {r?.confirmed_observations?.map((o, i) => <p key={i}>{o}</p>)}
        {r && (
          <details>
            <summary>Full report and recommendations</summary>
            <Details value={r} />
          </details>
        )}
      </section>
      <div className="specialist-grid">
        {agentKeys.map((key) => {
          const result = run?.specialist_results?.[key];
          return (
            <section
              key={key}
              className="agent-card"
              data-testid={"agent-" + key}
            >
              <h2>{agents[key]}</h2>
              {result?.findings?.length
                ? result.findings.map((f, i) => (
                    <details key={i} className="item">
                      <summary>
                        {f.description || f.title || f.finding_type}
                      </summary>
                      <Details value={f} />
                    </details>
                  ))
                : "No findings"}
              <details>
                <summary>Analysis details</summary>
                <Details value={result} />
              </details>
            </section>
          );
        })}
      </div>
    </>
  );
}
function field(
  test: string,
  name: string,
  label: string,
  options?: string[],
  required = false,
  initial = "",
) {
  return (
    <label>
      {label}
      {options ? (
        <select name={name} data-testid={test} defaultValue={initial}>
          {options.map((o) => (
            <option key={o} value={o}>
              {o || "Unknown"}
            </option>
          ))}
        </select>
      ) : (
        <input
          name={name}
          data-testid={test}
          required={required}
          defaultValue={initial}
          type={name === "amount" ? "number" : "text"}
          step="any"
        />
      )}
    </label>
  );
}

export default function App() {
  const [view, setView] = useState<View>("command");
  const [expanded, setExpanded] = useState(false);
  const [campaign, setCampaign] = useState("");
  function go(v: View, anchor?: string) {
    setExpanded(false);
    setView(v);
    review(undefined);
    window.scrollTo(0, 0);
    if (anchor)
      requestAnimationFrame(() =>
        document
          .querySelector<HTMLElement>('[data-testid="' + anchor + '"]')
          ?.scrollIntoView({ block: "start" }),
      );
  }
  useEffect(() => {
    const close = (e: KeyboardEvent) => {
      if (e.key === "Escape") setExpanded(false);
    };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, []);
  const [cases, setCases] = useState<IncidentSummary[]>([]);
  const [data, setData] = useState<Awaited<ReturnType<typeof loadCase>>>();
  const [health, setHealth] = useState("Connecting");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [notice, setNotice] = useState("");
  const [actor, setActor] = useState("");
  const [reason, setReason] = useState("");
  const [evidence, inspect] = useState<Evidence>();
  const [previous, review] = useState<Investigation>();
  const version = useRef(0);
  const id = data?.incident.incident_id ?? "";
  const latest = data?.latest_investigation;
  const stale =
    latest?.is_stale ||
    (latest &&
      latest.source_revision != null &&
      data?.incident.source_revision != null &&
      latest.source_revision !== data.incident.source_revision);
  useEffect(() => {
    let active = true;
    setCampaign("");
    if (id)
      req<{ plan: { campaign: string; organization: string } | null }>(
        "/api/v1/incidents/" + encodeURIComponent(id) + "/relief",
      )
        .then(({ plan }) => {
          if (active && plan)
            setCampaign(plan.organization + " / " + plan.campaign);
        })
        .catch(() => {
          if (active) setCampaign("Campaign unavailable");
        });
    return () => {
      active = false;
    };
  }, [data, id]);
  const relief = data ? (
    <Relief
      key={id}
      id={id}
      run={latest}
      transactions={data.transactions}
      actions={data.response_actions}
      review={() => go("response")}
      onCampaign={setCampaign}
      vaultOnly={view === "evidence"}
    />
  ) : null;
  async function refresh(selected = id, action?: () => Promise<string | void>) {
    const ticket = ++version.current;
    setBusy(true);
    setError("");
    review(undefined);
    inspect(undefined);
    if (selected !== id || action) setNotice("");
    try {
      const target = (await action?.()) || selected;
      const [status, list] = await Promise.all([
        api.health(),
        api.listIncidents(),
      ]);
      const next =
        list.incidents.find((c) => c.incident_id === target) ??
        list.incidents[0];
      const result = next ? await loadCase(next.incident_id) : undefined;
      if (ticket !== version.current) return;
      setHealth(status.status);
      setCases(list.incidents);
      setData(result);
    } catch (e) {
      if (ticket === version.current) {
        setHealth("Refresh failed");
        setError(String(e));
        setNotice("");
      }
    } finally {
      if (ticket === version.current) setBusy(false);
    }
  }
  useEffect(() => {
    void refresh();
    return () => {
      version.current++;
    };
  }, []);
  useEffect(() => {
    if (!busy && !error && latest?.status === "running") {
      const timer = setTimeout(() => void refresh(), 2000);
      return () => clearTimeout(timer);
    }
  }, [busy, error, latest]);
  function submit(
    event: FormEvent<HTMLFormElement>,
    kind: "event" | "transaction" | "incident",
  ) {
    event.preventDefault();
    const form = event.currentTarget;
    const values: Record<string, string | boolean | number> = {};
    new FormData(form).forEach((v, k) => {
      if (String(v).trim()) values[k] = String(v).trim();
    });
    void refresh(id, async () => {
      if (kind === "incident") {
        if (
          !values.incident_id ||
          cases.some((c) => c.incident_id === values.incident_id)
        )
          throw new Error("Enter a unique incident ID.");
        const created = await api.createIncident({
          incident_id: String(values.incident_id),
          title: String(values.title || ""),
        });
        form.reset();
        return created.incident.incident_id;
      }
      values.incident_id = id;
      if (values.success) values.success = values.success === "true";
      if (kind === "event") values.suspicious = !!values.suspicious;
      else values.amount = Number(values.amount);
      const result =
        kind === "event"
          ? await api.ingestEvents(id, {
              events: [values],
              auto_investigate: true,
            })
          : await api.ingestTransactions(id, {
              transactions: [values],
              auto_investigate: true,
            });
      setNotice(
        result.inserted + " added · " + result.duplicates + " duplicates",
      );
      if (result.inserted) form.reset();
    });
  }
  function investigate(force = false) {
    void refresh(id, async () => {
      await api.runInvestigation(id, { trigger: "manual", force });
    });
  }
  const locked = busy || !!error || !id;
  const selector = (
    <select
      aria-label="Selected incident"
      data-testid="incident-select"
      disabled={busy}
      value={id}
      onChange={(e) => refresh(e.target.value)}
    >
      {!id && <option value="">Select incident</option>}
      {cases.map((c) => (
        <option key={c.incident_id} value={c.incident_id}>
          {c.incident_id}
        </option>
      ))}
    </select>
  );
  return (
    <main className="layout">
      <aside className={expanded ? "rail expanded" : "rail"} id="navigation">
        <div className="brand">
          <span>
            <ShieldCheck size={25} />
          </span>
          <h1>
            SENTINELX <small>WinterShield</small>
          </h1>
          <button
            className="mobile"
            aria-label="Close navigation"
            onClick={() => setExpanded(false)}
          >
            <X />
          </button>
        </div>
        <nav aria-label="Workspace">
          {(Object.keys(views) as View[]).map((v) => {
            const Icon = navIcons[v];
            return (
              <div key={v}>
                {v === "command" && <h4>Workspace</h4>}
                {v === "investigation" && <h4>Investigation</h4>}
                {v === "evidence" && <h4>Operations</h4>}
                <button
                  aria-current={view === v ? "page" : undefined}
                  className={"nav-button " + (v === view ? "active" : "")}
                  data-testid={"nav-" + v}
                  onClick={() => go(v)}
                >
                  <Icon size={17} />
                  {views[v]}
                </button>
              </div>
            );
          })}
        </nav>
        <div className="rail-foot">
          <ShieldCheck size={17} />
          Simulated responses
        </div>
      </aside>
      {expanded && (
        <button
          className="shade"
          aria-label="Dismiss navigation"
          onClick={() => setExpanded(false)}
        />
      )}
      <header className="bar">
        <button
          className="mobile"
          aria-controls="navigation"
          aria-expanded={expanded}
          aria-label="Open navigation"
          onClick={() => setExpanded(true)}
        >
          <Menu />
        </button>
        <div className="campaign">
          <Layers3 size={18} />
          <div>
            <small>
              <span className="mobile-brand">SENTINELX WinterShield</span>
              <span className="desktop-label">Active campaign</span>
            </small>
            <b>{campaign || data?.incident.title || "Select an incident"}</b>
          </div>
        </div>
        <span
          className="connection"
          data-online={health === "healthy"}
          data-testid="health-status"
        >
          API {health}
        </span>
        <span className="sr" data-testid="selected-incident">
          {id || "No incident selected"}
        </span>
        {selector}
        <span className="sr" data-testid="latest-status">
          {latest?.status || "No investigation"}
        </span>
        {busy && (
          <span role="status" data-testid="loading-indicator">
            Loading…
          </span>
        )}
        <button
          aria-label="Refresh"
          title="Refresh"
          disabled={busy}
          onClick={() => refresh()}
        >
          <RefreshCw size={16} />
        </button>
      </header>
      <div className="page-title">
        <h2>{views[view]}</h2>
        <button
          className="primary"
          disabled={busy}
          data-testid="demo-init"
          onClick={() =>
            refresh(id, async () => {
              const demo = await api.initializeDemo();
              setNotice(demo.note || demo.title);
              go("command");
              return demo.incident_id;
            })
          }
        >
          <Play size={14} />
          Load HopeWinter demo
        </button>
      </div>
      {error && (
        <div className="error" role="alert" data-testid="error-banner">
          Unable to update. Check the API and retry. {error}{" "}
          <button onClick={() => refresh()}>Retry</button>
        </div>
      )}
      {notice && !busy && (
        <div className="success" data-testid="notice-banner">
          <span data-testid="demo-summary">{notice}</span>
        </div>
      )}
      {stale && (
        <div className="warn" data-testid="global-stale-warning">
          Stale investigation. Run a new investigation before making decisions.
        </div>
      )}
      <section data-testid={"view-" + view}>
        {view === "incidents" && relief}
        {!data && !busy && (
          <p className="empty">
            Create an incident in Winter Relief Campaigns or load the synthetic
            HopeWinter demo.
          </p>
        )}
        {view === "incidents" && (
          <>
            <form
              data-testid="incident-form"
              onSubmit={(e) => submit(e, "incident")}
            >
              {field(
                "new-incident-id",
                "incident_id",
                "Incident ID",
                undefined,
                true,
              )}
              {field("new-incident-title", "title", "Title")}
              <button disabled={busy} data-testid="incident-create">
                Create incident
              </button>
            </form>
            <button
              data-testid="investigate-run"
              disabled={locked}
              onClick={() => investigate()}
            >
              Run investigation
            </button>{" "}
            <button
              data-testid="force-rerun"
              disabled={locked}
              onClick={() => investigate(true)}
            >
              Force rerun
            </button>
            {cases.map((c) => (
              <p
                key={c.incident_id}
                data-testid={"incident-row-" + c.incident_id}
              >
                <button disabled={busy} onClick={() => refresh(c.incident_id)}>
                  {c.incident_id}
                </button>{" "}
                {c.title} · {c.status} · {c.updated_at}
              </p>
            ))}
          </>
        )}
        {data && view === "command" && (
          <Dashboard
            run={latest}
            stale={!!stale}
            events={data.counts.events}
            transactions={data.counts.transactions}
            pending={
              stale
                ? 0
                : data.response_actions.filter(
                    (a) =>
                      a.investigation_id === latest?.investigation_id &&
                      a.status === "pending",
                  ).length
            }
            evidence={data.evidence}
            open={go}
            inspect={(e) => {
              inspect(e);
              go("evidence", "evidence-detail");
            }}
            relief={relief}
            graph={
              data.counts.events || data.counts.transactions ? (
                <Graph
                  key={id + ":" + data.incident.updated_at}
                  id={id}
                  compact
                />
              ) : (
                <p>Add events or transactions to explore connections.</p>
              )
            }
          />
        )}
        {data && view === "security" && (
          <>
            <form
              key={id}
              className="submit-event-card"
              data-testid="event-form"
              onSubmit={(e) => submit(e, "event")}
            >
              {field("event-id", "event_id", "Event ID", undefined, true)}
              {field(
                "event-type",
                "event_type",
                "Event type",
                undefined,
                true,
                "login_failed",
              )}
              {field(
                "event-timestamp",
                "timestamp",
                "Timestamp (ISO)",
                undefined,
                true,
              )}
              {field("event-user", "user_id", "User")}
              {field("event-device", "device_id", "Device")}
              {field("event-ip", "ip_address", "IP address")}
              {field("event-cloud", "cloud_resource_id", "Cloud resource")}
              {field("event-success", "success", "Success", [
                "",
                "true",
                "false",
              ])}
              <label>
                <input
                  type="checkbox"
                  name="suspicious"
                  data-testid="event-suspicious"
                />{" "}
                Suspicious
              </label>
              <button disabled={locked} data-testid="event-submit">
                Submit event
              </button>
            </form>
            <table className="event-table" data-testid="event-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Type</th>
                  <th>User</th>
                  <th>Device</th>
                  <th>IP</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {data.events.map((e) => (
                  <tr data-testid={"event-row-" + e.event_id} key={e.event_id}>
                    <td>
                      <details>
                        <summary>{e.event_id}</summary>
                        <Details value={e} />
                      </details>
                    </td>
                    <td>{e.event_type}</td>
                    <td>{e.user_id}</td>
                    <td>{e.device_id}</td>
                    <td>{e.ip_address}</td>
                    <td>{e.timestamp}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.events.length && "No events yet."}
          </>
        )}
        {data && view === "financial" && (
          <>
            <form
              key={id}
              className="submit-tx-card"
              data-testid="transaction-form"
              onSubmit={(e) => submit(e, "transaction")}
            >
              {field(
                "tx-id",
                "transaction_id",
                "Transaction ID",
                undefined,
                true,
              )}
              {field("tx-type", "type", "Type", ["donation", "payout"])}
              {field("tx-amount", "amount", "Amount", undefined, true)}
              {field(
                "tx-currency",
                "currency",
                "Currency",
                undefined,
                true,
                "USD",
              )}
              {field("tx-donor", "donor_id", "Donor")}
              {field("tx-campaign", "campaign_id", "Campaign")}
              {field("tx-recipient", "recipient_id", "Recipient")}
              {field(
                "tx-timestamp",
                "timestamp",
                "Timestamp (ISO)",
                undefined,
                true,
              )}
              {field("tx-status", "status", "Status", [
                "pending",
                "completed",
                "failed",
                "refunded",
                "blocked",
              ])}
              <button disabled={locked} data-testid="transaction-submit">
                Submit transaction
              </button>
            </form>
            <details data-testid="financial-summary">
              <summary>Financial analysis</summary>
              <Details value={latest?.specialist_results?.financial} />
            </details>
            <table
              className="transaction-table"
              data-testid="transaction-table"
            >
              <thead>
                <tr>
                  <th>Transaction</th>
                  <th>Type</th>
                  <th>Amount</th>
                  <th>Campaign</th>
                  <th>Recipient</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {data.transactions.map((t) => (
                  <tr
                    key={t.transaction_id}
                    data-testid={"transaction-row-" + t.transaction_id}
                  >
                    <td>
                      <details>
                        <summary>{t.transaction_id}</summary>
                        <Details value={t} />
                      </details>
                    </td>
                    <td>{t.type}</td>
                    <td>
                      {t.amount} {t.currency}
                    </td>
                    <td>{t.campaign_id}</td>
                    <td>{t.recipient_id}</td>
                    <td>{t.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.transactions.length && "No transactions yet."}
          </>
        )}
        {data &&
          view === "graph" &&
          (data.counts.events || data.counts.transactions ? (
            <Graph key={id + ":" + data.incident.updated_at} id={id} />
          ) : (
            <p className="empty" data-testid="graph-empty">
              Add events or transactions to populate the graph.
            </p>
          ))}
        {data && view === "investigation" && (
          <>
            <p data-testid="investigation-status">
              {latest?.status || "No investigation"} {latest?.error}
            </p>
            <button
              disabled={locked}
              data-testid="investigate-run-2"
              onClick={() => investigate()}
            >
              Run investigation
            </button>
            {previous && (
              <p className="warn">
                Viewing history · {previous.investigation_id} ·{" "}
                {previous.status}{" "}
                <button onClick={() => review(undefined)}>
                  Return to latest
                </button>
              </p>
            )}
            <Report run={previous ?? latest} />
            <h3>Investigation history</h3>
            <div
              className="investigation-history"
              data-testid="investigation-table"
            >
              {data.investigations.map((i) => (
                <p
                  key={i.investigation_id}
                  data-testid={"investigation-row-" + i.investigation_id}
                >
                  <button onClick={() => review(i)}>
                    {i.investigation_id}
                  </button>{" "}
                  {i.status} · {i.created_at} · {i.trigger}{" "}
                  {i.is_stale && "stale"}
                </p>
              ))}
            </div>
          </>
        )}
        {data && view === "response" && (
          <>
            <p>
              Check supplier details and supporting evidence before scheduling
              distributions. Decisions are simulated and require analyst
              approval.
            </p>
            <label>
              Analyst
              <input
                data-testid="analyst-actor"
                value={actor}
                onChange={(e) => setActor(e.target.value)}
              />
            </label>
            <label>
              Decision reason
              <input
                data-testid="decision-reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </label>
            {stale && (
              <p className="warn" data-testid="response-stale-warning">
                Stale recommendations are locked.
              </p>
            )}
            {!data.response_actions.length && <p>No recommendations yet.</p>}
            {data.response_actions.map((a) => {
              const disabled =
                locked ||
                !actor.trim() ||
                !!stale ||
                latest?.status !== "completed" ||
                latest.investigation_id !== a.investigation_id ||
                a.status !== "pending";
              return (
                <article
                  key={a.action_id}
                  className="action-item"
                  data-testid={"action-" + a.action_id}
                >
                  <strong>{a.recommendation}</strong> · {a.status} {a.actor}{" "}
                  {a.reason}
                  <div className="action-buttons">
                    {(["approve", "reject"] as const).map((choice) => (
                      <button
                        key={choice}
                        disabled={disabled}
                        data-testid={choice + "-" + a.action_id}
                        onClick={() =>
                          refresh(id, async () => {
                            await api[
                              choice === "approve"
                                ? "approveAction"
                                : "rejectAction"
                            ](a.action_id, { actor: actor.trim(), reason });
                          })
                        }
                      >
                        {choice}
                      </button>
                    ))}
                  </div>
                  <details>
                    <summary>Action details</summary>
                    <Details value={a} />
                  </details>
                </article>
              );
            })}
          </>
        )}
        {data && view === "evidence" && (
          <>
            {relief}
            {evidence && (
              <div
                className="evidence-detail-panel"
                data-testid="evidence-detail"
              >
                <Details value={evidence} />
              </div>
            )}
            <table className="evidence-records" data-testid="evidence-table">
              <thead>
                <tr>
                  <th>Evidence ID</th>
                  <th>Source</th>
                  <th>Description</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {data.evidence.map((e) => (
                  <tr
                    key={e.id ?? e.evidence_id}
                    data-testid={"evidence-row-" + e.evidence_id}
                  >
                    <td>{e.evidence_id}</td>
                    <td>{e.source}</td>
                    <td>{e.description}</td>
                    <td>
                      <button
                        onClick={() => {
                          inspect(e);
                          window.scrollTo(0, 0);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.evidence.length && "No evidence yet."}
          </>
        )}
        {data && view === "audit" && (
          <>
            <Report run={latest} />
          </>
        )}
        {data && (view === "audit" || view === "evidence") && (
          <>
            <h3>Audit trail</h3>
            <table className="audit-table" data-testid="audit-table">
              <tbody>
                {data.audit_log.map((a) => (
                  <tr key={a.audit_id} data-testid={"audit-row-" + a.audit_id}>
                    <td>{a.created_at}</td>
                    <td>{a.event_type}</td>
                    <td>{a.actor}</td>
                    <td>
                      <details>
                        <summary>Details</summary>
                        <Details value={a} />
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </section>
    </main>
  );
}
