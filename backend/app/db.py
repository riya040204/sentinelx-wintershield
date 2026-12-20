"""Minimal SQLite persistence for local automation (stdlib only)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "sentinelx.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    # Stable-enough unique id for local demo (time + random bytes).
    import os
    return f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"


class Database:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    @contextmanager
    def session(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            if immediate:
                # Serialize writers so revisions and investigation claims cannot race.
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def write_session(self) -> Iterator[sqlite3.Connection]:
        with self.session(immediate=True) as conn:
            yield conn

    def init(self) -> None:
        with self.session() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS relief_plans (
                    incident_id TEXT PRIMARY KEY, plan TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS relief_archives (
                    incident_id TEXT, storage TEXT, object_key TEXT, saved TEXT,
                    digest TEXT, payload BLOB, PRIMARY KEY(incident_id, storage)
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    source_revision INTEGER NOT NULL DEFAULT 0,
                    investigation_needed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp TEXT,
                    source TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, event_id),
                    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS financial_transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    transaction_id TEXT NOT NULL,
                    tx_type TEXT NOT NULL,
                    timestamp TEXT,
                    source TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, transaction_id),
                    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS evidence_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    timestamp TEXT,
                    synthetic INTEGER NOT NULL DEFAULT 1,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, evidence_id),
                    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    trigger TEXT NOT NULL,
                    snapshot_hash TEXT NOT NULL,
                    source_revision INTEGER,
                    is_stale INTEGER NOT NULL DEFAULT 0,
                    input_summary_json TEXT NOT NULL DEFAULT '{}',
                    report_json TEXT,
                    specialist_results_json TEXT,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT,
                    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS response_actions (
                    action_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT,
                    reason TEXT,
                    outcome TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(investigation_id) REFERENCES investigations(investigation_id),
                    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    investigation_id TEXT,
                    action_id TEXT,
                    event_type TEXT NOT NULL,
                    actor TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_incident ON security_events(incident_id);
                CREATE INDEX IF NOT EXISTS idx_tx_incident ON financial_transactions(incident_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence_records(incident_id);
                CREATE INDEX IF NOT EXISTS idx_investigations_incident ON investigations(incident_id);
                CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id);
                """
            )
            self._migrate_schema(conn)

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        """Add automation columns to databases created before revisions existed."""
        def add_column(table: str, column: str, definition: str) -> None:
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if column not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

        add_column("incidents", "source_revision", "INTEGER NOT NULL DEFAULT 0")
        add_column("incidents", "investigation_needed", "INTEGER NOT NULL DEFAULT 0")
        add_column("investigations", "source_revision", "INTEGER")
        add_column("investigations", "is_stale", "INTEGER NOT NULL DEFAULT 0")

    # --- helpers ---
    def _row(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return dict(row)

    def _rows(self, rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
        return [dict(r) for r in rows]

    # --- incidents ---
    def upsert_incident(self, incident_id: str, title: str | None = None, metadata: dict | None = None) -> dict[str, Any]:
        now = utc_now()
        with self.write_session() as conn:
            existing = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE incidents SET updated_at=?, title=COALESCE(?, title), metadata_json=? WHERE incident_id=?",
                    (now, title, json.dumps(metadata or json.loads(existing["metadata_json"])), incident_id),
                )
            else:
                conn.execute(
                    "INSERT INTO incidents (incident_id, title, status, created_at, updated_at, metadata_json) VALUES (?, ?, 'open', ?, ?, ?)",
                    (incident_id, title or f"Incident {incident_id}", now, now, json.dumps(metadata or {})),
                )
                self._audit_conn(conn, incident_id=incident_id, event_type="incident.created", details={"incident_id": incident_id})
            row = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            return self._row(row)  # type: ignore[return-value]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.session() as conn:
            return self._row(conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone())

    def list_incidents(self) -> list[dict[str, Any]]:
        with self.session() as conn:
            return self._rows(conn.execute("SELECT * FROM incidents ORDER BY updated_at DESC").fetchall())

    # --- ingestion ---
    def insert_security_events(self, incident_id: str, events: list[dict[str, Any]], source: str | None = None) -> dict[str, int]:
        now = utc_now()
        inserted = 0
        duplicates = 0
        with self.write_session() as conn:
            if conn.execute("SELECT 1 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone() is None:
                raise ValueError("Incident not found")
            for event in events:
                event_id = str(event.get("event_id") or event.get("eventID") or event.get("id") or "")
                if not event_id:
                    raise ValueError("Each security event must include event_id")
                payload = dict(event)
                payload.setdefault("incident_id", incident_id)
                try:
                    conn.execute(
                        """
                        INSERT INTO security_events (incident_id, event_id, event_type, timestamp, source, payload_json, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            incident_id,
                            event_id,
                            str(payload.get("event_type") or payload.get("type") or "unknown"),
                            payload.get("timestamp") or payload.get("eventTime"),
                            source or payload.get("source"),
                            json.dumps(payload),
                            now,
                        ),
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    duplicates += 1
            if inserted:
                revision = self._mark_source_changed_conn(conn, incident_id, now)
                self._audit_conn(conn, incident_id=incident_id, event_type="events.ingested", details={
                    "inserted": inserted,
                    "duplicates": duplicates,
                    "source": source,
                    "source_revision": revision,
                })
        return {"inserted": inserted, "duplicates": duplicates, "total_received": len(events)}

    def insert_financial_transactions(self, incident_id: str, transactions: list[dict[str, Any]], source: str | None = None) -> dict[str, int]:
        now = utc_now()
        inserted = 0
        duplicates = 0
        with self.write_session() as conn:
            if conn.execute("SELECT 1 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone() is None:
                raise ValueError("Incident not found")
            for tx in transactions:
                tx_id = str(tx.get("transaction_id") or "")
                if not tx_id:
                    raise ValueError("Each transaction must include transaction_id")
                payload = dict(tx)
                payload.setdefault("incident_id", incident_id)
                try:
                    conn.execute(
                        """
                        INSERT INTO financial_transactions (incident_id, transaction_id, tx_type, timestamp, source, payload_json, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (incident_id, tx_id, str(payload.get("type") or "unknown"), payload.get("timestamp"), source or payload.get("source"), json.dumps(payload), now),
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    duplicates += 1
            if inserted:
                revision = self._mark_source_changed_conn(conn, incident_id, now)
                self._audit_conn(conn, incident_id=incident_id, event_type="transactions.ingested", details={
                    "inserted": inserted,
                    "duplicates": duplicates,
                    "source": source,
                    "source_revision": revision,
                })
        return {"inserted": inserted, "duplicates": duplicates, "total_received": len(transactions)}

    def get_security_events(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            rows = conn.execute("SELECT payload_json FROM security_events WHERE incident_id=? ORDER BY id ASC", (incident_id,)).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    def get_financial_transactions(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            rows = conn.execute("SELECT payload_json FROM financial_transactions WHERE incident_id=? ORDER BY id ASC", (incident_id,)).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    def counts(self, incident_id: str) -> dict[str, int]:
        with self.session() as conn:
            ev = conn.execute("SELECT COUNT(*) c FROM security_events WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            tx = conn.execute("SELECT COUNT(*) c FROM financial_transactions WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            evd = conn.execute("SELECT COUNT(*) c FROM evidence_records WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            inv = conn.execute("SELECT COUNT(*) c FROM investigations WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            return {"events": ev, "transactions": tx, "evidence": evd, "investigations": inv}

    def has_sufficient_data(self, incident_id: str) -> bool:
        """A four-agent investigation needs both a cyber and a financial record."""
        counts = self.counts(incident_id)
        return counts["events"] >= 1 and counts["transactions"] >= 1

    def _mark_source_changed_conn(self, conn: sqlite3.Connection, incident_id: str, now: str) -> int:
        conn.execute(
            "UPDATE incidents SET source_revision=source_revision+1, investigation_needed=1, updated_at=? WHERE incident_id=?",
            (now, incident_id),
        )
        revision = conn.execute(
            "SELECT source_revision FROM incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()["source_revision"]
        stale_count = conn.execute(
            "UPDATE investigations SET is_stale=1 WHERE incident_id=? AND is_stale=0",
            (incident_id,),
        ).rowcount
        if stale_count:
            self._audit_conn(conn, incident_id=incident_id, event_type="investigation.stale", details={
                "source_revision": revision,
                "stale_investigations": stale_count,
            })
        return int(revision)

    def claim_investigation(self, incident_id: str, trigger: str, force: bool = False) -> dict[str, Any]:
        """Atomically claim a consistent snapshot for one investigation run."""
        now = utc_now()
        with self.write_session() as conn:
            incident = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if incident is None:
                raise ValueError("Incident not found")

            events = [json.loads(r["payload_json"]) for r in conn.execute(
                "SELECT payload_json FROM security_events WHERE incident_id=? ORDER BY id ASC", (incident_id,)
            ).fetchall()]
            transactions = [json.loads(r["payload_json"]) for r in conn.execute(
                "SELECT payload_json FROM financial_transactions WHERE incident_id=? ORDER BY id ASC", (incident_id,)
            ).fetchall()]

            if not events or not transactions:
                return {
                    "status": "insufficient_data",
                    "detail": "Investigation requires at least one security event and one financial transaction.",
                }

            running = conn.execute(
                "SELECT * FROM investigations WHERE incident_id=? AND status='running' ORDER BY rowid DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
            if running is not None:
                return {
                    "status": "already_running",
                    "investigation": self._hydrate_investigation(running),
                }

            snapshot_hash = self.snapshot_hash(events, transactions)
            latest_any = conn.execute(
                "SELECT * FROM investigations WHERE incident_id=? ORDER BY rowid DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
            latest_completed = conn.execute(
                "SELECT * FROM investigations WHERE incident_id=? AND status='completed' ORDER BY rowid DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
            # A failed/incomplete run is safely retried; it must not be hidden
            # behind an older completed snapshot with the same hash.
            retryable_failure = latest_any is not None and latest_any["status"] in {"failed", "incomplete"}
            if (
                not force
                and not retryable_failure
                and latest_completed is not None
                and latest_completed["snapshot_hash"] == snapshot_hash
                and not incident["investigation_needed"]
            ):
                return {
                    "status": "duplicate_snapshot",
                    "investigation": self._hydrate_investigation(latest_completed),
                }

            inv_id = new_id("INV")
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, incident_id, status, trigger, snapshot_hash,
                    source_revision, is_stale, input_summary_json, created_at, updated_at
                ) VALUES (?, ?, 'running', ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    inv_id,
                    incident_id,
                    trigger,
                    snapshot_hash,
                    incident["source_revision"],
                    json.dumps({"event_count": len(events), "transaction_count": len(transactions)}),
                    now,
                    now,
                ),
            )
            # This claim consumes the current revision. Any insert after this point
            # increments the revision and marks this investigation stale.
            conn.execute(
                "UPDATE incidents SET investigation_needed=0, updated_at=? WHERE incident_id=?",
                (now, incident_id),
            )
            self._audit_conn(conn, incident_id=incident_id, investigation_id=inv_id, event_type="investigation.started", details={
                "trigger": trigger,
                "snapshot_hash": snapshot_hash,
                "source_revision": incident["source_revision"],
            })
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (inv_id,)).fetchone()
            return {
                "status": "claimed",
                "investigation": self._hydrate_investigation(row),
                "events": events,
                "transactions": transactions,
                "snapshot_hash": snapshot_hash,
                "source_revision": incident["source_revision"],
            }

    def needs_follow_up(self, incident_id: str, investigation_id: str) -> bool:
        """True when source records changed after the supplied run was claimed."""
        with self.session() as conn:
            incident = conn.execute(
                "SELECT source_revision, investigation_needed FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            inv = conn.execute(
                "SELECT source_revision FROM investigations WHERE investigation_id=?", (investigation_id,)
            ).fetchone()
            if incident is None or inv is None:
                return False
            return bool(incident["investigation_needed"]) or (
                inv["source_revision"] is not None
                and int(incident["source_revision"]) > int(inv["source_revision"])
            )

    # --- evidence ---
    def upsert_evidence(self, incident_id: str, records: list[dict[str, Any]]) -> int:
        now = utc_now()
        inserted = 0
        with self.session() as conn:
            for r in records:
                try:
                    conn.execute(
                        """INSERT INTO evidence_records (incident_id, evidence_id, source, event_type, description, timestamp, synthetic, metadata_json, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (incident_id, r["evidence_id"], r.get("source", "system"), r.get("event_type", "unknown"), r.get("description", ""), r.get("timestamp"), 1 if r.get("synthetic", True) else 0, json.dumps(r.get("metadata", {})), now),
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    pass
        return inserted

    def get_evidence(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            rows = conn.execute("SELECT * FROM evidence_records WHERE incident_id=? ORDER BY id ASC", (incident_id,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
                d["synthetic"] = bool(d["synthetic"])
                out.append(d)
            return out

    # --- investigations ---
    def create_investigation(self, incident_id: str, trigger: str, snapshot_hash: str, input_summary: dict[str, Any], force: bool = False) -> dict[str, Any]:
        """Compatibility helper; orchestration should use claim_investigation()."""
        claim = self.claim_investigation(incident_id, trigger, force=force)
        if claim["status"] != "claimed":
            raise ValueError(f"Cannot claim investigation: {claim['status']}")
        return claim["investigation"]

    def complete_investigation(self, investigation_id: str, report: dict[str, Any], specialist_results: dict[str, Any], status: str = "completed") -> dict[str, Any]:
        now = utc_now()
        if status not in {"completed", "incomplete"}:
            raise ValueError("status must be completed or incomplete")
        with self.write_session() as conn:
            conn.execute(
                """UPDATE investigations SET status=?, report_json=?, specialist_results_json=?, updated_at=?, completed_at=?, error=NULL WHERE investigation_id=?""",
                (status, json.dumps(report), json.dumps(specialist_results), now, now, investigation_id),
            )
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
            inv = self._hydrate_investigation(row)
            self._audit_conn(conn, incident_id=inv["incident_id"] if inv else None, investigation_id=investigation_id, event_type=f"investigation.{status}", details={"overall_risk_score": report.get("overall_risk_score"), "severity": report.get("severity")})
            return inv  # type: ignore[return-value]

    def fail_investigation(self, investigation_id: str, error: str) -> dict[str, Any]:
        now = utc_now()
        with self.write_session() as conn:
            conn.execute(
                """UPDATE investigations SET status='failed', error=?, updated_at=?, completed_at=? WHERE investigation_id=?""",
                (error, now, now, investigation_id),
            )
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
            inv = self._hydrate_investigation(row)
            self._audit_conn(conn, incident_id=inv["incident_id"] if inv else None, investigation_id=investigation_id, event_type="investigation.failed", details={"error": error})
            return inv  # type: ignore[return-value]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self.session() as conn:
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
            return self._hydrate_investigation(row)

    def latest_investigation(self, incident_id: str, status: str | None = None) -> dict[str, Any] | None:
        with self.session() as conn:
            if status:
                row = conn.execute("SELECT * FROM investigations WHERE incident_id=? AND status=? ORDER BY rowid DESC LIMIT 1", (incident_id, status)).fetchone()
            else:
                row = conn.execute("SELECT * FROM investigations WHERE incident_id=? ORDER BY rowid DESC LIMIT 1", (incident_id,)).fetchone()
            return self._hydrate_investigation(row)

    def list_investigations(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            rows = conn.execute("SELECT * FROM investigations WHERE incident_id=? ORDER BY rowid DESC", (incident_id,)).fetchall()
            return [self._hydrate_investigation(r) for r in rows]  # type: ignore[misc]

    def has_running_investigation(self, incident_id: str) -> bool:
        with self.session() as conn:
            row = conn.execute("SELECT 1 FROM investigations WHERE incident_id=? AND status='running' LIMIT 1", (incident_id,)).fetchone()
            return row is not None

    def _hydrate_investigation(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["input_summary"] = json.loads(d.pop("input_summary_json") or "{}")
        d["report"] = json.loads(d["report_json"]) if d.get("report_json") else None
        d.pop("report_json", None)
        d["specialist_results"] = json.loads(d["specialist_results_json"]) if d.get("specialist_results_json") else None
        d.pop("specialist_results_json", None)
        d["is_stale"] = bool(d.get("is_stale"))
        d["source_revision"] = d.get("source_revision")
        return d

    # --- response actions / audit ---
    def create_response_action(self, investigation_id: str, incident_id: str, recommendation: str, action_type: str, actor: str | None = None) -> dict[str, Any]:
        now = utc_now()
        action_id = new_id("ACT")
        with self.write_session() as conn:
            conn.execute(
                """INSERT INTO response_actions (action_id, investigation_id, incident_id, recommendation, action_type, status, actor, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)""",
                (action_id, investigation_id, incident_id, recommendation, action_type, actor, now, now),
            )
            self._audit_conn(conn, incident_id=incident_id, investigation_id=investigation_id, action_id=action_id, event_type="response_action.created", details={"action_type": action_type, "recommendation": recommendation})
            row = conn.execute("SELECT * FROM response_actions WHERE action_id=?", (action_id,)).fetchone()
            return self._row(row)  # type: ignore[return-value]

    def decide_response_action(self, action_id: str, decision: str, actor: str, reason: str | None = None) -> dict[str, Any]:
        now = utc_now()
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be approved or rejected")
        with self.write_session() as conn:
            row = conn.execute("SELECT * FROM response_actions WHERE action_id=?", (action_id,)).fetchone()
            if row is None:
                raise ValueError("Response action not found")
            if row["status"] != "pending":
                raise ValueError(f"Response action is already {row['status']}")

            inv = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id=?", (row["investigation_id"],)
            ).fetchone()
            if inv is None:
                raise ValueError("Investigation for response action not found")

            incident = conn.execute(
                "SELECT source_revision FROM incidents WHERE incident_id=?", (row["incident_id"],)
            ).fetchone()
            is_stale = bool(inv["is_stale"]) if "is_stale" in inv.keys() else False
            revision_changed = (
                incident is not None
                and inv["source_revision"] is not None
                and int(incident["source_revision"]) > int(inv["source_revision"])
            )
            newer = conn.execute(
                """
                SELECT 1 FROM investigations
                WHERE incident_id=? AND rowid > (
                    SELECT rowid FROM investigations WHERE investigation_id=?
                ) LIMIT 1
                """,
                (row["incident_id"], row["investigation_id"]),
            ).fetchone()
            latest = conn.execute(
                "SELECT * FROM investigations WHERE incident_id=? ORDER BY rowid DESC LIMIT 1",
                (row["incident_id"],),
            ).fetchone()
            latest_is_current = (
                latest is not None
                and latest["investigation_id"] == row["investigation_id"]
                and latest["status"] == "completed"
            )
            if is_stale or revision_changed or newer is not None or not latest_is_current:
                raise ValueError(
                    "STALE_INVESTIGATION: source data changed or a newer investigation exists; "
                    "review the current investigation before deciding this simulated response."
                )

            outcome = None
            if decision == "approved":
                # Simulated only - no real payment holds/account blocks/AWS mutations.
                outcome = f"SIMULATED: {row['action_type']} recorded for analyst-approved execution. No real-world action taken."
            conn.execute(
                """UPDATE response_actions SET status=?, actor=?, reason=?, outcome=?, updated_at=? WHERE action_id=?""",
                (decision, actor, reason, outcome, now, action_id),
            )
            updated = conn.execute("SELECT * FROM response_actions WHERE action_id=?", (action_id,)).fetchone()
            action = self._row(updated)
            self._audit_conn(conn, incident_id=action["incident_id"], investigation_id=action["investigation_id"], action_id=action_id, event_type=f"response_action.{decision}", details={"actor": actor, "reason": reason, "outcome": outcome, "simulated": True})
            return action  # type: ignore[return-value]

    def list_response_actions(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            return self._rows(conn.execute("SELECT * FROM response_actions WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall())

    def list_audit_log(self, incident_id: str) -> list[dict[str, Any]]:
        with self.session() as conn:
            rows = conn.execute("SELECT * FROM audit_log WHERE incident_id=? ORDER BY created_at ASC", (incident_id,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json") or "{}")
                out.append(d)
            return out

    def _audit_conn(self, conn: sqlite3.Connection, *, event_type: str, incident_id: str | None = None, investigation_id: str | None = None, action_id: str | None = None, actor: str | None = None, details: dict[str, Any] | None = None) -> None:
        conn.execute(
            """INSERT INTO audit_log (audit_id, incident_id, investigation_id, action_id, event_type, actor, details_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (new_id("AUD"), incident_id, investigation_id, action_id, event_type, actor, json.dumps(details or {}), utc_now()),
        )

    # --- snapshot hash ---
    @staticmethod
    def snapshot_hash(events: list[dict[str, Any]], transactions: list[dict[str, Any]]) -> str:
        payload = {
            "events": events,
            "transactions": transactions,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return sha256(raw).hexdigest()
