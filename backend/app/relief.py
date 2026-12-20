"""One relief plan per incident. Prices are coordinator estimates."""
from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, StringConstraints, model_validator

from app.api.platform_routes import get_db
from app.demo import INCIDENT_ID, CAMPAIGN_ID
from app import vault

router = APIRouter(prefix="/api/v1/incidents/{incident_id}")
Money = Annotated[Decimal, Field(gt=0, max_digits=12, decimal_places=2)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class Item(BaseModel):
    category: Literal["Blankets", "Warm clothing", "Food kits", "Heating kits"]
    quantity: int = Field(gt=0, le=10000000, strict=True)
    unit_cost: Money
    distribution: date


class Plan(BaseModel):
    organization: Name
    campaign: Name
    campaign_id: Name
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    budget: Money
    beneficiaries: int | None = Field(default=None, gt=0, le=100000000, strict=True)
    items: list[Item] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def distinct_categories(self):
        if len({i.category for i in self.items}) != len(self.items):
            raise ValueError("Choose each aid category only once")
        return self


DEMO = Plan(organization="HopeWinter Foundation", campaign="Winter essentials",
            campaign_id=CAMPAIGN_ID, currency="USD", budget=12000, beneficiaries=300,
            items=[Item(category=c, quantity=q, unit_cost=p, distribution=d)
                   for c, q, p, d in [("Blankets", 300, 20, "2026-12-23"),
                                       ("Warm clothing", 100, 30, "2026-12-24"),
                                       ("Food kits", 200, 15, "2026-12-25")]])


def read_plan(db, incident_id):
    if not db.get_incident(incident_id):
        raise HTTPException(404, "Unknown incident")
    with db.session() as conn:
        row = conn.execute("SELECT plan FROM relief_plans WHERE incident_id=?", (incident_id,)).fetchone()
    return Plan.model_validate_json(row[0]) if row else None


@router.put("/relief")
def save(incident_id: str, plan: Plan, db=Depends(get_db)):
    read_plan(db, incident_id)
    with db.write_session() as conn:
        conn.execute("INSERT OR REPLACE INTO relief_plans VALUES (?,?)",
                     (incident_id, plan.model_dump_json()))
    return assess(incident_id, db)


@router.get("/relief")
def assess(incident_id: str, db=Depends(get_db)):
    plan = read_plan(db, incident_id)
    run = db.latest_investigation(incident_id) or {}
    txs = db.get_financial_transactions(incident_id)
    report = run.get("report") or {}
    amount = report.get("financial_exposure")
    reason = None
    if not plan:
        reason = "Add a distribution plan to compare purchasing power."
    elif run.get("status") != "completed" or run.get("is_stale") or run.get("source_revision") != db.get_incident(incident_id)["source_revision"]:
        reason = "Complete a current investigation before estimating purchasing power."
    elif not txs or any(t.get("campaign_id") != plan.campaign_id for t in txs):
        reason = "Every transaction must belong to this campaign before estimating impact."
    elif report.get("financial_exposure_currency") != plan.currency or any(str(t.get("currency", "")).upper() != plan.currency for t in txs):
        reason = "Check transaction currencies. No exchange rates are assumed."
    elif amount is None or not Decimal(str(amount)).is_finite() or amount < 0:
        reason = "No usable exposure estimate."
    total = sum((i.quantity * i.unit_cost for i in plan.items), Decimal(0)) if plan else None
    return dict(plan=plan, reason=reason, planned_cost=total,
                run_id=run.get("investigation_id"), exposure=None if reason else amount,
                equivalents=[] if reason else [int(Decimal(str(amount)) // i.unit_cost) for i in plan.items],
                vault=vault.status(db, incident_id))


@router.post("/archive")
def export(incident_id: str, db=Depends(get_db)):
    if incident_id != INCIDENT_ID:
        raise HTTPException(409, "Only the synthetic HopeWinter seed can be archived.")
    impact = assess(incident_id, db)
    if impact["reason"]:
        raise HTTPException(409, impact["reason"])
    return vault.store(db, impact)


@router.get("/archive")
def retrieve(incident_id: str, db=Depends(get_db)):
    return vault.retrieve(db, incident_id)
