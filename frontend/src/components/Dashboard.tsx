import { type ReactNode, type CSSProperties } from "react";
import {
  Activity,
  ArrowUpRight,
  BadgeDollarSign,
  BookOpenCheck,
  BrainCircuit,
  CheckCircle2,
  ChevronRight,
  CircleAlert,
  ClipboardList,
  FileSearch,
  Fingerprint,
  Gauge,
  Landmark,
  Network,
  ScanEye,
  ShieldCheck,
  ShieldAlert,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import type { Evidence, Investigation } from "../api";

function Panel({
  title,
  icon: Icon,
  action,
  children,
}: {
  title: string;
  icon: LucideIcon;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <article className="panel">
      <header>
        <Icon size={17} />
        <h3>{title}</h3>
        {action}
      </header>
      {children}
    </article>
  );
}
const labels = {
  cyber: "Cyber Threat Analyst",
  financial: "Financial Fraud Analyst",
  graph: "Graph Intelligence Analyst",
  lead: "Lead Investigator",
};
const icons = {
  cyber: ShieldCheck,
  financial: Landmark,
  graph: Waypoints,
  lead: BrainCircuit,
};
const tones = {
  cyber: "#68afff",
  financial: "#ffbd58",
  graph: "#b498ff",
  lead: "#46d9ab",
};
const keys = Object.keys(labels) as (keyof typeof labels)[];
function metric(
  Icon: LucideIcon,
  title: string,
  value: ReactNode,
  color: string,
) {
  return (
    <div className="metric" style={{ "--tone": color } as CSSProperties}>
      <Icon size={18} />
      <span>{title}</span>
      <strong>{value ?? "—"}</strong>
    </div>
  );
}
export default function Dashboard({
  run,
  evidence,
  graph,
  relief,
  open,
  inspect,
  stale,
  events,
  transactions,
  pending,
}: {
  run?: Investigation | null;
  evidence: Evidence[];
  graph: ReactNode;
  relief: ReactNode;
  stale: boolean;
  events: number;
  transactions: number;
  pending: number;
  open: (
    view: "investigation" | "financial" | "graph" | "response" | "evidence",
    anchor?: string,
  ) => void;
  inspect: (record: Evidence) => void;
}) {
  const report = run?.report;
  const specialists = run?.specialist_results;
  const finance = specialists?.financial?.summary;
  const observations = report?.confirmed_observations ?? [];
  const currency = report?.financial_exposure_currency ?? "";
  const amount = (n?: number) =>
    n == null
      ? "—"
      : n.toLocaleString("en-US", { maximumFractionDigits: 2 }) +
        " " +
        currency;
  const status = stale ? "Stale" : (run?.status ?? "Not started");
  const severity = report?.severity?.toUpperCase();
  const tone =
    severity === "HIGH" || severity === "CRITICAL"
      ? "#ff727c"
      : severity === "MEDIUM"
        ? tones.financial
        : severity === "LOW"
          ? tones.lead
          : "#acbbcf";
  const next = report?.recommended_actions ?? [];
  const observationGroups = keys
    .slice(0, 3)
    .map((key) => observations.find((o) => o.startsWith("[" + key + "_")))
    .filter((o): o is string => !!o);
  return (
    <>
      <div className="metrics">
        {metric(Gauge, "Overall risk", report?.overall_risk_score, tone)}
        {metric(ShieldAlert, "Severity", severity, tone)}
        {metric(
          BadgeDollarSign,
          "Potential exposure",
          amount(report?.financial_exposure),
          tones.financial,
        )}
        {metric(Fingerprint, "Total evidence", evidence.length, tones.cyber)}
        {metric(
          status === "completed" ? CheckCircle2 : Activity,
          "Investigation",
          status,
          status === "completed"
            ? tones.lead
            : status === "failed"
              ? "#ff727c"
              : tones.financial,
        )}
      </div>
      <div className="workspace">
        <div className="stack">
          <Panel
            title="Investigation summary"
            icon={FileSearch}
            action={
              <button
                className="link"
                data-testid="goto-investigation"
                onClick={() => open("investigation")}
              >
                Full report <ArrowUpRight />
              </button>
            }
          >
            <div className="case-counts">
              {events} events &nbsp; / &nbsp; {transactions} transactions &nbsp;
              / &nbsp; {pending} pending approvals
            </div>
            <p className="lede">
              {report?.summary ||
                run?.error ||
                "Run an investigation from Winter Relief Campaigns to see the lead report."}
            </p>
            <h4>Evidence-backed observations</h4>
            {(observationGroups.length
              ? observationGroups
              : observations.slice(0, 3)
            ).map((o, i) => {
              const text = o
                .replace(/^\[[^\]]+\]\s*/, "")
                .replace(/^[A-Z_]+:\s*/, "")
                .split(" (MITRE")[0];
              const key = keys.find((k) => o.startsWith("[" + k + "_"));
              return (
                <button
                  className="finding"
                  key={i}
                  onClick={() =>
                    open("investigation", key ? "agent-" + key : "lead-report")
                  }
                >
                  <span style={{ background: key ? tones[key] : tones.lead }} />
                  {text}
                  <ChevronRight />
                </button>
              );
            })}
            {!observations.length && <p>No confirmed observations.</p>}
            {report?.potential_attack_pattern && (
              <div className="pattern">
                <Network size={17} />
                <div>
                  <b>Potential cross-domain relationship</b>
                  <p>{report.potential_attack_pattern}</p>
                </div>
              </div>
            )}
          </Panel>
          {relief}
          <Panel
            title="Recommended next steps"
            icon={ClipboardList}
            action={
              <button className="link" onClick={() => open("response")}>
                Review actions <ChevronRight />
              </button>
            }
          >
            {stale ? (
              <p>Refresh the investigation before acting.</p>
            ) : next.length ? (
              <>
                <ol>
                  {next.slice(0, 2).map((text, i) => (
                    <li key={i}>{text}</li>
                  ))}
                </ol>
                {next.length > 2 && (
                  <details>
                    <summary>
                      Show {next.length - 2} more recommendations
                    </summary>
                    <ol start={3}>
                      {next.slice(2).map((t, i) => (
                        <li key={i}>{t}</li>
                      ))}
                    </ol>
                  </details>
                )}
              </>
            ) : (
              <p>No recommendations yet.</p>
            )}
          </Panel>
        </div>
        <div className="stack">
          <Panel title="Agent analysis" icon={ScanEye}>
            <div className="analysts">
              {keys.map((key) => {
                const Icon = icons[key];
                const result = key === "lead" ? undefined : specialists?.[key];
                const score =
                  key === "lead"
                    ? report?.overall_risk_score
                    : result && "risk_score" in result
                      ? result.risk_score
                      : undefined;
                const count =
                  key === "lead"
                    ? report?.confirmed_observations?.length
                    : result?.findings?.length;
                return (
                  <button
                    key={key}
                    className="analyst"
                    style={{ "--tone": tones[key] } as CSSProperties}
                    onClick={() =>
                      open(
                        "investigation",
                        key === "lead" ? "lead-report" : "agent-" + key,
                      )
                    }
                  >
                    <Icon size={19} />
                    <strong>{labels[key]}</strong>
                    <ArrowUpRight size={14} />
                    <span>
                      {count ?? "—"}{" "}
                      {key === "lead" ? "observations" : "findings"}
                      {score != null && " · Risk " + score}
                    </span>
                    <small>
                      {(key === "lead" ? report : result)
                        ? status
                        : run?.status === "completed"
                          ? "Unavailable"
                          : status}
                    </small>
                  </button>
                );
              })}
            </div>
          </Panel>
          <Panel
            title="Entity relationships"
            icon={Network}
            action={
              <button
                className="link"
                data-testid="goto-graph"
                onClick={() => open("graph")}
              >
                Open Full Graph <ArrowUpRight />
              </button>
            }
          >
            {graph}
          </Panel>
          <Panel
            title="Financial exposure"
            icon={CircleAlert}
            action={
              <button className="link" onClick={() => open("financial")}>
                Transactions <ChevronRight />
              </button>
            }
          >
            <div className="breakdown">
              <span>
                Flagged donations
                <b>{amount(finance?.suspicious_donation_amount)}</b>
              </span>
              <span>
                Flagged payouts
                <b>{amount(finance?.suspicious_payout_amount)}</b>
              </span>
              <span>
                Pending review<b>{amount(finance?.pending_review_amount)}</b>
              </span>
            </div>
            <p>
              {report?.financial_exposure_note ||
                "Awaiting a financial assessment."}
            </p>
          </Panel>
          <Panel
            title="Evidence preview"
            icon={BookOpenCheck}
            action={
              <button className="link" onClick={() => open("evidence")}>
                View all <ChevronRight />
              </button>
            }
          >
            {evidence.slice(0, 9).map((e) => (
              <button
                className="evidence-link"
                key={e.evidence_id}
                onClick={() => inspect(e)}
              >
                <Fingerprint />
                {e.evidence_id}
                <span>{e.event_type}</span>
                <ChevronRight />
              </button>
            ))}
            {!evidence.length && <p>No evidence yet.</p>}
          </Panel>
        </div>
      </div>
    </>
  );
}
