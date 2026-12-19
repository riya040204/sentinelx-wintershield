"""Local snapshots by default. S3 is explicitly enabled by the operator."""
import hashlib
import json
import os
import re
import uuid
from contextlib import closing

import boto3
from aws_lambda_powertools.utilities.validation import validate
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException

from app.demo import INCIDENT_ID, EVENTS, TRANSACTIONS
from app.db import utc_now


def closed(**fields):
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


def array(schema):
    return {"type": "array", "items": schema, "minItems": 1}


IDS = [e["event_id"] for e in EVENTS] + ["FIN-" + t["transaction_id"] for t in TRANSACTIONS]
KINDS = {e["event_id"]: e["event_type"] for e in EVENTS}
KINDS.update({"FIN-" + t["transaction_id"]: t["type"] for t in TRANSACTIONS})
NUMBER = {"type": "number", "minimum": 0}
COUNT = {"type": "integer", "minimum": 0}
SCHEMA = closed(
    synthetic={"const": True},
    report=closed(severity={"enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                  score=NUMBER, findings=closed(cyber=COUNT, financial=COUNT, graph=COUNT)),
    impact=closed(potential_exposure=NUMBER, currency={"const": "USD"},
                  alternatives=array(closed(category={"enum": ["Blankets", "Warm clothing", "Food kits", "Heating kits"]},
                                            planned=COUNT, unit_cost=NUMBER, equivalent=COUNT))),
    evidence=array(closed(reference={"enum": IDS}, kind={"enum": sorted(set(KINDS.values()))})),
)


def mode():
    return "S3" if os.getenv("SENTINELX_VAULT") == "s3" else "SQLite"


def status(db, incident_id):
    with db.session() as conn:
        row = conn.execute("SELECT saved FROM relief_archives WHERE incident_id=? AND storage=?",
                           (incident_id, mode())).fetchone()
    return {"storage": mode(), "saved": row[0] if row else None, "eligible": incident_id == INCIDENT_ID}


def s3(key, payload=None):
    owner = os.getenv("SENTINELX_S3_OWNER", "")
    bucket = os.getenv("SENTINELX_S3_BUCKET")
    region = os.getenv("AWS_REGION")
    if not bucket or not region or not re.fullmatch(r"[0-9]{12}", owner):
        raise HTTPException(503, "S3 configuration incomplete. No cloud operation attempted.")
    try:
        client = boto3.client("s3", region_name=region, config=Config(
            ignore_configured_endpoint_urls=True, connect_timeout=4, read_timeout=8, retries={"max_attempts": 1}))
        args = dict(Bucket=bucket, ExpectedBucketOwner=owner, Key="wintershield/synthetic/" + key + ".json")
        protections = client.get_public_access_block(Bucket=bucket, ExpectedBucketOwner=owner)
        flags = protections["PublicAccessBlockConfiguration"]
        if not all(flags.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            raise HTTPException(503, "S3 requires all bucket public access blocks.")
        if payload is not None:
            client.put_object(**args, Body=payload, ContentType="application/json",
                              ServerSideEncryption="AES256", IfNoneMatch="*")
            return
        with closing(client.get_object(**args)["Body"]) as stream:
            return stream.read(65537)
    except (BotoCoreError, ClientError, OSError, ValueError):
        raise HTTPException(503, "S3 operation failed. Check private bucket access and region.") from None


def store(db, impact):
    run = db.latest_investigation(INCIDENT_ID)
    records = db.get_evidence(INCIDENT_ID)
    if (not run or run["investigation_id"] != impact["run_id"] or run["is_stale"]
            or db.get_security_events(INCIDENT_ID) != EVENTS
            or db.get_financial_transactions(INCIDENT_ID) != TRANSACTIONS
            or sorted(r["evidence_id"] for r in records if r["synthetic"]) != sorted(IDS)
            or len(records) != len(IDS)):
        raise HTTPException(409, "Only the unchanged synthetic demo records are eligible.")
    report = run["report"]
    plan = impact["plan"]
    snapshot = {
        "synthetic": True,
        "report": {"severity": report["severity"], "score": report["overall_risk_score"],
                   "findings": {k: len(run["specialist_results"][k]["findings"])
                                for k in ("cyber", "financial", "graph")}},
        "impact": {"potential_exposure": impact["exposure"], "currency": plan.currency,
                   "alternatives": [dict(category=i.category, planned=i.quantity,
                                         unit_cost=float(i.unit_cost), equivalent=n)
                                    for i, n in zip(plan.items, impact["equivalents"], strict=True)]},
        "evidence": [dict(reference=r["evidence_id"], kind=KINDS[r["evidence_id"]]) for r in records],
    }
    validate(event=snapshot, schema=SCHEMA)
    payload = json.dumps(snapshot, allow_nan=False).encode()
    key = uuid.uuid4().hex
    storage = mode()
    if storage == "S3":
        s3(key, payload)
    with db.write_session() as conn:
        conn.execute("INSERT OR REPLACE INTO relief_archives VALUES (?,?,?,?,?,?)",
                     (INCIDENT_ID, storage, key, utc_now(), hashlib.sha256(payload).hexdigest(),
                      payload if storage == "SQLite" else None))
    return status(db, INCIDENT_ID)


def retrieve(db, incident_id):
    with db.session() as conn:
        row = conn.execute("SELECT * FROM relief_archives WHERE incident_id=? AND storage=?",
                           (incident_id, mode())).fetchone()
    if not row or incident_id != INCIDENT_ID:
        raise HTTPException(404, "No archive in this storage mode.")
    payload = s3(row["object_key"]) if mode() == "S3" else row["payload"]
    if hashlib.sha256(payload).hexdigest() != row["digest"]:
        raise HTTPException(409, "Archive integrity check failed.")
    snapshot = json.loads(payload)
    validate(event=snapshot, schema=SCHEMA)
    return snapshot
