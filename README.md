# TenantScope | Attribute-based analytics access

Run this local teaching project with Python 3.10+ and the standard library.
Extract the ZIP, open the folder containing app.py in VS Code, then open a terminal.
On Windows use the following commands. On Linux or macOS substitute python3 for py.

```powershell
py app.py demo
py app.py audit
py -m unittest -v
```

The demo runs nine requests and should show four allows and five denials.
The synthetic dataset resets on each run. Audit history persists beside app.py
in audit.sqlite3, so use a writable directory. Tests use isolated databases.

## Try one change at a time

```powershell
py app.py check ravi atlas orders summary
py app.py check ravi atlas orders read
py app.py check maya nova tickets read
py app.py check maya atlas tickets read
py app.py check asha atlas expenses summary --unmanaged
py app.py check asha atlas orders read --no-mfa
py app.py audit --full
```

Ravi sees two west orders totalling INR 4,600. The east order worth INR 2,100
is excluded before aggregation. Requesting individual rows fails because Ravi
has summary access only. Maya sees two Nova tickets and cannot switch to Atlas.
The last two checks isolate device trust and MFA. A single check exits with
0 on allow and 1 on denial or database failure. Read the reason in the output.

## Policy model

| Synthetic subject | Tenant | Regions | Domains | Clearance | Detail |
|---|---|---|---|---:|---|
| asha, finance analyst | atlas | west, east | sales, finance | 3 | yes |
| ravi, external partner | atlas | west | sales | 1 | no |
| maya, service analyst | nova | east | sales, support | 2 | yes |
| dev, regional analyst | atlas | east | sales, finance | 2 | yes |
| lee, suspended account | nova | east | sales | 1 | yes |

Job descriptions explain the scenarios. Only the attributes drive decisions.
Lee alone has active set to false.

| Resource | Domain | Minimum clearance | Projected measure |
|---|---|---:|---|
| orders | sales | 1 | revenue_inr |
| tickets | support | 2 | resolution_minutes |
| expenses | finance | 3 | cost_inr |

1. **Request** — app.py supplies a simulated identity, target tenant, dataset,
   action and environment. MFA and managed device default to true for demonstrations.
2. **Attribute resolution** — access.py looks up the subject and resource in
   fixtures.py. The requested tenant must match the trusted subject tenant.
3. **Decision** — policy.py rejects unknown or inactive subjects, unknown tables
   and unsupported actions. All accesses require MFA, domain membership,
   sufficient clearance and at least one region. Read requires detail permission.
   Read and all level 3 requests require a managed device. The first failed rule
   supplies the reason. Successful decisions carry permitted regions.
4. **Enforcement** — access.py executes a fixed query only on allow. Tenant and
   region values are bound parameters. Each table has a composite scope index.
   Summary groups permitted rows by region and returns counts and totals.
   Read projects up to 100 records in ID order. Private notes never appear.
5. **Audit** — each call to fetch records a UUID, UTC timestamp, policy version,
   request, resolved attributes, permitted scope, decision, reason, execution
   outcome and returned row count. A summary counts result groups. Query errors
   are distinct from policy denials. Failure to commit the audit prevents release.
   The audit command displays the newest 20 events. Full mode includes the
   attribute snapshots. The log omits result values.

## Deployment boundary

This simulator lets the operator switch identities and inspect all audit records.
It does not authenticate users or verify devices. Local file owners can edit code
and logs. Use synthetic data only. For a deployed service, derive identity and MFA
from verified sessions, source device and user attributes from trusted services,
restrict database credentials to the service, independently enforce tenant
boundaries in storage, and route audit events to restricted tamper-resistant
storage. Add a minimum group size rule if small aggregates could reveal individuals.

## Verification

test_access.py covers row and column scope, aggregation, a second tenant,
sensitive data, eleven denial scenarios, empty region scope, attribute changes,
audit contents, audit failure, query failure and read-only database mode.
