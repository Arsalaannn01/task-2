import json
import sqlite3
import unittest
from dataclasses import replace

from access import AccessLayer
from fixtures import CATALOG, DIRECTORY, sample_database
from policy import Environment, Request, evaluate


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.data = sample_database()
        self.log = sqlite3.connect(":memory:")
        self.addCleanup(self.data.close)
        self.addCleanup(self.log.close)
        self.layer = AccessLayer(self.data, self.log)
        self.base = Request("asha", "atlas", "orders", "read")

    def test_tenant_and_projection(self):
        decision, rows = self.layer.fetch(self.base)
        self.assertTrue(decision.allowed)
        self.assertEqual([r["id"] for r in rows], [1, 2, 3])
        self.assertEqual(set(rows[0]), {"id", "region", "revenue_inr"})

    def test_partner_scope_before_aggregation(self):
        request = Request("ravi", "atlas", "orders", "summary", Environment(True, False))
        self.assertEqual(self.layer.fetch(request)[1], [
            {"region": "west", "records": 2, "total_revenue_inr": 4600}
        ])

    def test_second_tenant(self):
        request = Request("maya", "nova", "tickets", "read")
        self.assertEqual([r["id"] for r in self.layer.fetch(request)[1]], [4, 5])

    def test_sensitive_summary(self):
        request = replace(self.base, table="expenses", action="summary")
        self.assertEqual([r["total_cost_inr"] for r in self.layer.fetch(request)[1]],
                         [650, 1300])

    def test_denials_never_query_data(self):
        queries = []
        self.data.set_trace_callback(queries.append)
        cases = [
            (dict(identity="lee"), "inactive_or_unknown"),
            (dict(identity="unknown"), "inactive_or_unknown"),
            (dict(tenant="nova"), "tenant_mismatch"),
            (dict(table="unknown"), "unknown_resource"),
            (dict(action="delete"), "unsupported_action"),
            (dict(identity="ravi"), "summary_only"),
            (dict(table="tickets"), "domain_restricted"),
            (dict(identity="dev", table="expenses"), "insufficient_clearance"),
            (dict(environment=Environment(False)), "mfa_required"),
            (dict(environment=Environment(True, False)), "managed_device_required"),
            (dict(table="expenses", action="summary", environment=Environment(True, False)),
             "managed_device_required"),
        ]
        for changes, reason in cases:
            with self.subTest(changes=changes):
                result, rows = self.layer.fetch(replace(self.base, **changes))
                self.assertFalse(result.allowed)
                self.assertEqual(result.reason, reason)
                self.assertEqual(rows, [])
        self.assertEqual(queries, [])
        count = self.log.execute("SELECT COUNT(*) FROM events WHERE decision='DENY'")
        self.assertEqual(count.fetchone()[0], len(cases))

    def test_empty_scope(self):
        subject = replace(DIRECTORY["asha"], regions=())
        self.assertFalse(evaluate(self.base, subject, CATALOG["orders"]).allowed)

    def test_attributes_determine_access(self):
        subject = replace(DIRECTORY["asha"], detailed=False)
        self.assertFalse(evaluate(self.base, subject, CATALOG["orders"]).allowed)

    def test_audit_context(self):
        self.layer.fetch(self.base)
        self.layer.fetch(replace(self.base, tenant="nova"))
        events = self.log.execute(
            "SELECT decision, outcome, row_count, context FROM events ORDER BY seq"
        ).fetchall()
        self.assertEqual([e[:3] for e in events], [("ALLOW", "served", 3),
                                                  ("DENY", "blocked", 0)])
        self.assertEqual(json.loads(events[0][3])["subject"]["clearance"], 3)
        self.assertNotIn("1200", events[0][3])

    def test_audit_failure_blocks_release(self):
        self.log.execute("PRAGMA query_only = ON")
        with self.assertRaises(sqlite3.Error):
            self.layer.fetch(self.base)

    def test_query_error_is_audited(self):
        self.data.close()
        with self.assertRaises(sqlite3.Error):
            self.layer.fetch(self.base)
        event = self.log.execute("SELECT outcome, row_count FROM events").fetchone()
        self.assertEqual(event, ("query_error", 0))

    def test_read_only_store(self):
        self.assertEqual(self.data.execute("PRAGMA query_only").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
