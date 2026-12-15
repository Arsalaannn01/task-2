"""Run with python app.py demo."""
import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from access import AccessLayer
from fixtures import sample_database
from policy import Environment, Request

AUDIT = Path(__file__).with_name("audit.sqlite3")
CASES = (
    Request("asha", "atlas", "orders", "read"),
    Request("ravi", "atlas", "orders", "summary"),
    Request("ravi", "atlas", "orders", "read"),
    Request("maya", "nova", "tickets", "read"),
    Request("maya", "atlas", "tickets", "read"),
    Request("dev", "atlas", "expenses", "summary"),
    Request("asha", "atlas", "expenses", "summary"),
    Request("asha", "atlas", "expenses", "summary", Environment(managed=False)),
    Request("asha", "atlas", "orders", "read", Environment(mfa=False)),
)


def display(layer, request):
    decision, rows = layer.fetch(request)
    env = request.environment
    status = "ALLOW" if decision.allowed else "DENY"
    print(f"\n{status:5}  {request.identity:<8} {request.action:<8} "
          f"{request.tenant}.{request.table}  |  {decision.reason}")
    if not env.mfa or not env.managed:
        print(f"       MFA={env.mfa}  managed={env.managed}")
    if rows:
        print("       " + " ".join(f"{key:>18}" for key in rows[0]))
        for row in rows:
            print("       " + " ".join(f"{value:>18}" for value in row.values()))
    return decision.allowed


def main():
    parser = argparse.ArgumentParser(description="TenantScope | ABAC simulator")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="Compare nine requests")
    audit = commands.add_parser("audit", help="Inspect latest local events")
    audit.add_argument("--full", action="store_true", help="Include attributes")
    check = commands.add_parser("check", help="Simulate one request")
    for field in ("identity", "tenant", "table", "action"):
        check.add_argument(field)
    check.add_argument("--no-mfa", action="store_true")
    check.add_argument("--unmanaged", action="store_true")
    args = parser.parse_args()
    with closing(sample_database()) as data, closing(sqlite3.connect(AUDIT)) as log:
        log.row_factory = sqlite3.Row
        layer = AccessLayer(data, log)
        if args.command == "audit":
            for event in log.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 20"):
                item = dict(event)
                context = json.loads(item.pop("context"))
                item["context"] = context if args.full else context["request"]
                print(json.dumps(item, indent=2 if args.full else None))
        elif args.command == "demo":
            print("TENANTSCOPE  /  Synthetic analytics  /  ABAC decisions")
            allowed = sum(display(layer, case) for case in CASES)
            print(f"\n{allowed} allowed | {len(CASES)-allowed} denied | {AUDIT.name}")
        else:
            env = Environment(not args.no_mfa, not args.unmanaged)
            request = Request(args.identity, args.tenant, args.table, args.action, env)
            return 0 if display(layer, request) else 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except sqlite3.Error:
        raise SystemExit("Database or audit failure. Request aborted.")
