"""Synthetic directory, trusted resource catalog and disposable analytics DB."""
import sqlite3
from types import MappingProxyType

from policy import Resource, Subject

DIRECTORY = MappingProxyType({
    "asha": Subject("atlas", ("west", "east"), ("sales", "finance"), 3, True),
    "ravi": Subject("atlas", ("west",), ("sales",), 1, False),
    "maya": Subject("nova", ("east",), ("sales", "support"), 2, True),
    "dev": Subject("atlas", ("east",), ("sales", "finance"), 2, True),
    "lee": Subject("nova", ("east",), ("sales",), 1, True, active=False),
})

CATALOG = MappingProxyType({
    "orders": Resource("sales", 1, "revenue_inr"),
    "tickets": Resource("support", 2, "resolution_minutes"),
    "expenses": Resource("finance", 3, "cost_inr"),
})


def sample_database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    for table, resource in CATALOG.items():
        # Identifiers come exclusively from the application catalog.
        db.execute(f"""CREATE TABLE {table} (
            id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, region TEXT NOT NULL,
            {resource.measure} INTEGER NOT NULL, private_note TEXT NOT NULL)""")
        db.execute(f"CREATE INDEX scope_{table} ON {table}(tenant, region)")
    rows = [
        ("atlas", "west", 1200, 25, 500),
        ("atlas", "west", 3400, 12, 800),
        ("atlas", "east", 2100, 40, 650),
        ("nova", "east", 7600, 17, 900),
        ("nova", "east", 1800, 23, 720),
        ("nova", "west", 9900, 55, 480),
    ]
    for tenant, region, revenue, minutes, cost in rows:
        for table, value in (("orders", revenue), ("tickets", minutes),
                             ("expenses", cost)):
            db.execute(f"INSERT INTO {table} VALUES(NULL, ?, ?, ?, ?)",
                       (tenant, region, value, "internal only"))
    db.commit()
    db.execute("PRAGMA query_only = ON")
    return db
