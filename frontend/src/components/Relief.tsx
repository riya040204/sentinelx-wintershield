import { useState, useEffect, type FormEvent } from "react";
import {
  req,
  type Investigation,
  type Transaction,
  type ResponseAction,
} from "../api";

const categories = ["Blankets", "Warm clothing", "Food kits", "Heating kits"];
type Item = {
  category: string;
  quantity: number;
  unit_cost: string;
  distribution: string;
};
type Plan = {
  organization: string;
  campaign: string;
  campaign_id: string;
  budget: string;
  currency: string;
  beneficiaries: number | null;
  items: Item[];
};
type Vault = { storage: string; saved: string | null; eligible: boolean };
type Impact = {
  plan: Plan | null;
  reason: string | null;
  run_id?: string;
  planned_cost: string;
  exposure: number | null;
  equivalents: number[];
  vault: Vault;
};
type Snapshot = {
  report: { severity: string; score: number; findings: Record<string, number> };
  impact: {
    potential_exposure: number;
    currency: string;
    alternatives: { category: string; equivalent: number }[];
  };
  evidence: { reference: string; kind: string }[];
};

function Editor({
  plan,
  save,
  busy,
}: {
  plan: Plan | null;
  save: (p: Plan) => void;
  busy: boolean;
}) {
  const [count, setCount] = useState(plan?.items.length ?? 1);
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const val = (key: string) => String(form.get(key) ?? "").trim();
    save({
      organization: val("organization"),
      campaign: val("campaign"),
      campaign_id: val("campaign_id"),
      currency: val("currency"),
      budget: val("budget"),
      beneficiaries: Number(val("beneficiaries")) || null,
      items: Array.from({ length: count }, (_, i) => ({
        category: val("category" + i),
        quantity: Number(val("quantity" + i)),
        unit_cost: val("cost" + i),
        distribution: val("date" + i),
      })),
    });
  }
  return (
    <form onSubmit={submit} className="plan-form">
      <label>
        Organization
        <input
          name="organization"
          required
          maxLength={100}
          defaultValue={plan?.organization}
        />
      </label>
      <label>
        Campaign
        <input
          name="campaign"
          required
          maxLength={100}
          defaultValue={plan?.campaign}
        />
      </label>
      <label>
        Transaction campaign ID
        <input
          name="campaign_id"
          required
          maxLength={100}
          defaultValue={plan?.campaign_id}
        />
      </label>
      <label>
        Budget
        <input
          name="budget"
          type="number"
          required
          min=".01"
          step=".01"
          defaultValue={plan?.budget}
        />
      </label>
      <label>
        Currency (3 letters)
        <input
          name="currency"
          required
          pattern="[A-Z]{3}"
          defaultValue={plan?.currency}
        />
      </label>
      <label>
        Intended people (optional)
        <input
          type="number"
          name="beneficiaries"
          min="1"
          defaultValue={plan?.beneficiaries ?? ""}
        />
      </label>
      {Array.from({ length: count }, (_, i) => {
        const row = plan?.items[i];
        return (
          <fieldset key={i}>
            <label>
              Winter essentials
              <select
                name={"category" + i}
                defaultValue={row?.category ?? categories[i]}
              >
                {categories.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <label>
              Planned units
              <input
                required
                name={"quantity" + i}
                type="number"
                min="1"
                defaultValue={row?.quantity}
              />
            </label>
            <label>
              Estimated cost per unit
              <input
                required
                name={"cost" + i}
                type="number"
                min=".01"
                step=".01"
                defaultValue={row?.unit_cost}
              />
            </label>
            <label>
              Distribution date
              <input
                required
                name={"date" + i}
                type="date"
                defaultValue={row?.distribution}
              />
            </label>
          </fieldset>
        );
      })}
      <button
        type="button"
        disabled={count === 4}
        onClick={() => setCount(count + 1)}
      >
        Add category
      </button>
      <button
        type="button"
        disabled={count === 1}
        onClick={() => setCount(count - 1)}
      >
        Remove last category
      </button>
      <button className="primary" disabled={busy}>
        Save plan
      </button>
    </form>
  );
}

export default function Relief({
  id,
  run,
  transactions,
  actions,
  review,
  onCampaign,
  vaultOnly,
}: {
  id: string;
  run?: Investigation | null;
  transactions: Transaction[];
  actions: ResponseAction[];
  review: () => void;
  onCampaign: (name: string) => void;
  vaultOnly: boolean;
}) {
  const [data, setData] = useState<Impact>();
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [editing, edit] = useState(false);
  const [error, fail] = useState("");
  const [busy, lock] = useState(false);
  const [message, notify] = useState("");
  const base = "/api/v1/incidents/" + encodeURIComponent(id);
  useEffect(() => {
    let active = true;
    fail("");
    setData(undefined);
    req<Impact>(base + "/relief")
      .then((d) => {
        if (active) setData(d);
      })
      .catch(() => {
        if (active)
          fail("Relief plan unavailable. Check the updated API and refresh.");
      });
    return () => {
      active = false;
    };
  }, [base, run, transactions]);
  async function perform(task: () => Promise<void>) {
    lock(true);
    fail("");
    notify("");
    try {
      await task();
    } catch (e) {
      fail(String(e));
    } finally {
      lock(false);
    }
  }
  if (!data)
    return <p role="status">{error || "Loading distribution plan…"}</p>;
  const { plan, reason, vault } = data;
  const mismatch = (run?.investigation_id ?? null) !== (data.run_id ?? null);
  const blocked = mismatch
    ? "Investigation changed. Refresh before reviewing."
    : reason;
  const flagged =
    run?.specialist_results?.financial?.suspicious_transaction_ids ?? [];
  const rows = transactions.filter((t) => flagged.includes(t.transaction_id));
  const pending = actions.filter(
    (a) =>
      a.investigation_id === run?.investigation_id && a.status === "pending",
  );
  const money = (n: number | string) =>
    Number(n).toLocaleString("en-US", { maximumFractionDigits: 2 }) +
    " " +
    plan?.currency;
  return (
    <section className="relief" data-testid="impact">
      {!vaultOnly && (
        <>
          {" "}
          <div className="relief-title">
            <div>
              <small>WINTER RELIEF IMPACT CENTER</small>
              <h2>
                {plan
                  ? plan.organization + " / " + plan.campaign
                  : "Plan a winter distribution"}
              </h2>
            </div>
            <button disabled={busy} onClick={() => edit(!editing)}>
              {editing ? "Cancel" : plan ? "Edit plan" : "Create plan"}
            </button>
          </div>
          {editing && (
            <Editor
              plan={plan}
              busy={busy}
              save={(p) =>
                perform(async () => {
                  setData(
                    await req<Impact>(base + "/relief", {
                      method: "PUT",
                      body: JSON.stringify(p),
                    }),
                  );
                  onCampaign(p.organization + " / " + p.campaign);
                  edit(false);
                  setSnapshot(undefined);
                  notify("Distribution plan saved.");
                })
              }
            />
          )}
        </>
      )}{" "}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {message && (
        <p className="success" role="status">
          {message}
        </p>
      )}
      {!vaultOnly && !plan && (
        <p>
          Create a plan to connect distribution dates and estimated prices to
          this investigation.
        </p>
      )}{" "}
      {!vaultOnly && plan && (
        <>
          <div className="relief-metrics">
            <span>
              Campaign budget <b>{money(plan.budget)}</b>
            </span>
            <span>
              Planned purchases <b>{money(data.planned_cost)}</b>
            </span>
            <span>
              Intended people <b>{plan.beneficiaries ?? "Unspecified"}</b>
            </span>
            <span>
              Potential exposure{" "}
              <b>
                {blocked || data.exposure === null
                  ? "Unavailable"
                  : money(data.exposure)}
              </b>
            </span>
          </div>
          {Number(data.planned_cost) > Number(plan.budget) && (
            <p className="warn">
              Planned purchases exceed the campaign budget.
            </p>
          )}
          <p>
            {blocked ||
              "Compare one item at a time. Each estimate uses the same funds under review. These are alternatives, not confirmed losses or missing supplies."}
          </p>
          <div className="aid-grid">
            {plan.items.map((item, i) => (
              <article key={item.category}>
                <h3>{item.category}</h3>
                <p>
                  {item.quantity} planned at {money(item.unit_cost)} each
                </p>
                <p>
                  Distribute{" "}
                  {new Date(item.distribution + "T00:00:00").toLocaleDateString(
                    "en-GB",
                    { day: "numeric", month: "short", year: "numeric" },
                  )}
                </p>
                {!blocked && (
                  <strong>{data.equivalents[i]} whole units equivalent</strong>
                )}
              </article>
            ))}
          </div>
          {!blocked && (
            <div className="continuity">
              <h3>Before releasing supplier funds</h3>
              {rows.length > 0 && (
                <p>
                  A delayed payment check could shorten the time to order
                  supplies. Confirm the delivery window with the supplier.
                </p>
              )}
              {rows.length ? (
                rows.map((t) => (
                  <p key={t.transaction_id}>
                    <b>{t.transaction_id}</b> · {t.status} {t.type} ·{" "}
                    {money(t.amount)} —{" "}
                    {t.type === "payout"
                      ? "Verify the payee against the supplier invoice before the order deadline."
                      : "Reconcile this donation before counting it toward purchases."}
                  </p>
                ))
              ) : (
                <p>
                  No individual transactions flagged by the financial analyst.
                </p>
              )}
              {pending.length > 0 && (
                <>
                  <p>Analyst review · {pending[0].recommendation}</p>
                  <button onClick={review}>Review simulated actions</button>
                </>
              )}
            </div>
          )}
        </>
      )}
      <details open={vaultOnly || undefined} className="vault">
        <summary>
          Evidence vault ·{" "}
          {vault.storage === "SQLite" ? "Local SQLite · S3 off" : "S3 selected"}{" "}
          · {vault.saved ? "Snapshot available" : "No snapshot"}
        </summary>
        <p>
          Only the original synthetic HopeWinter records qualify. AWS Powertools
          validates the report summary, purchasing estimates and evidence
          references locally on write and read.
        </p>
        <button
          disabled={busy || !!blocked || !vault.eligible}
          onClick={() =>
            perform(async () => {
              const result = await req<Vault>(base + "/archive", {
                method: "POST",
              });
              setData({ ...data, vault: result });
              setSnapshot(undefined);
              notify("Validated and archived to " + result.storage);
            })
          }
        >
          Archive snapshot
        </button>{" "}
        <button
          disabled={busy || !vault.saved}
          onClick={() =>
            perform(async () => {
              setSnapshot(await req<Snapshot>(base + "/archive"));
              notify(
                "Retrieved from " +
                  vault.storage +
                  " · integrity and AWS Powertools checks passed",
              );
            })
          }
        >
          Retrieve snapshot
        </button>
        {snapshot && (
          <article data-testid="snapshot">
            <h3>Archived synthetic report · {vault.saved}</h3>
            <p>
              {snapshot.report.severity} · Risk {snapshot.report.score} ·{" "}
              {snapshot.impact.potential_exposure} {snapshot.impact.currency}{" "}
              potentially exposed
            </p>
            <p>
              {snapshot.impact.alternatives
                .map((a) => a.equivalent + " " + a.category)
                .join(" or ")}
            </p>
            <p>
              Findings ·{" "}
              {Object.entries(snapshot.report.findings)
                .map(([k, v]) => k + " " + v)
                .join(" / ")}
            </p>
            <p>
              Evidence ·{" "}
              {snapshot.evidence
                .map((e) => e.reference + " (" + e.kind + ")")
                .join(", ")}
            </p>
          </article>
        )}
      </details>
    </section>
  );
}
