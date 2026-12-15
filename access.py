"""Policy enforcement and durable audit trail for the local simulator."""
import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from uuid import uuid4

from fixtures import CATALOG, DIRECTORY
from policy import VERSION, Decision, Request, evaluate


class AccessLayer:
    def __init__(self, data: sqlite3.Connection, audit: sqlite3.Connection):
        self._data = data
        self._audit = audit
        audit.execute("""CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL,
            utc TEXT NOT NULL, policy TEXT NOT NULL, context TEXT NOT NULL,
            decision TEXT NOT NULL, reason TEXT NOT NULL,
            outcome TEXT NOT NULL, row_count INTEGER NOT NULL)""")

    def fetch(self, request: Request) -> tuple[Decision, list[dict]]:
        subject = DIRECTORY.get(request.identity)
        resource = CATALOG.get(request.table)
        decision = evaluate(request, subject, resource)
        rows = []
        outcome = "blocked"
        try:
            if decision.allowed:
                outcome = "query_error"
                rows = self._select(request, decision)
                outcome = "served"
        finally:
            # Commit before returning any rows. Audit failures propagate.
            context = {
                "request": asdict(request),
                "subject": asdict(subject) if subject else None,
                "resource": asdict(resource) if resource else None,
                "scope": decision.regions,
            }
            with self._audit:
                self._audit.execute(
                    """INSERT INTO events (event_id, utc, policy, context,
                       decision, reason, outcome, row_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (uuid4().hex, datetime.now(timezone.utc).isoformat(),
                     VERSION, json.dumps(context),
                     "ALLOW" if decision.allowed else "DENY",
                     decision.reason, outcome, len(rows)),
                )
        return decision, rows

    def _select(self, request: Request, decision: Decision) -> list[dict]:
        # Recover the trusted identifier, never interpolate caller text.
        table = next(name for name in CATALOG if name == request.table)
        measure = CATALOG[table].measure
        markers = ",".join("?" for _ in decision.regions)
        scope = f"FROM {table} WHERE tenant = ? AND region IN ({markers})"
        if request.action == "summary":
            sql = (f"SELECT region, COUNT(*) AS records, SUM({measure}) "
                   f"AS total_{measure} {scope} GROUP BY region ORDER BY region")
        elif request.action == "read":
            sql = f"SELECT id, region, {measure} {scope} ORDER BY id LIMIT 100"
        else:
            raise ValueError("Unsupported query")
        params = (request.tenant, *decision.regions)
        return [dict(row) for row in self._data.execute(sql, params)]
