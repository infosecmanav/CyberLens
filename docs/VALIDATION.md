# Deployment and validation

The [analyst guide](TRIAGE.md) covers the demonstration. This page describes local boundaries and reproducible checks for the saved triage workspace. Use a trusted development machine with synthetic inputs.

## Safe defaults

Triage submission, demo loading, the skill switch, report extraction, maps and ATT&CK mapping work without an intelligence provider connection. There is no LLM integration, automatic closure or external ticket write. The demo library stores all observations as simulations. New evidence checks create a new revision, and the prior assessment remains accessible through Activity.

```mermaid
flowchart LR
  A[Signed-in analyst] --> B[Ticket access and role check]
  B --> C{Live enabled and member?}
  C -->|No| X[Keep local]
  C -->|Yes| D[Display indicator and provider list]
  D --> E{User approves selection?}
  E -->|No| X
  E -->|Yes| F[Validate entire batch on server]
  F -->|Any blocked input| X
  F -->|Eligible| G[Fixed HTTPS provider endpoints]
  G --> H[No HTTP redirects]
  H --> I[Bounded provider observations]
  I --> J[Check access and revision again]
  J --> K[New evidence snapshot]
```

### Access and data handling

- Compose binds PostgreSQL, FastAPI and Angular to loopback. Set `BACKEND_HOST_PORT` to remap the host API port if needed. The Angular container still uses port 8000 internally.
- Use a unique `APP_SECRET_KEY` in the ignored `.env`. The development credentials and open registration flow are unsuitable for a public deployment. The first user is admin. Subsequent accounts start as analysts without shared triage membership.
- A decision requires an authenticated role, a reason and the current record revision. Viewers cannot submit or modify data. Hunters cannot close or reopen incidents. An administrator can add accounts to one shared workspace. Existing investigation and feed modules have their own access and network policies.
- The upload endpoint accepts raw bytes. It does not render documents or save the binary. A separate Python process receives the bytes on standard input with an empty environment, an isolated import path and a ten-second deadline. Linux additionally caps CPU time and virtual memory. The worker rejects network and subprocess audit events. DOCX parsing reads only the document XML, rejects DTDs and ignores external relationships.
- These are process safeguards. An OS-level sandbox would also isolate the filesystem and network namespace. Use synthetic or approved documents in this prototype. No malware execution, remote page previews, macros, live redirect traversal or automatic file submission is needed.
- Original text, history and exported reviews can contain confidential material. This build has no automatic retention schedule or field-level encryption. Protect database volumes and exports under your organization's policy. Tokens live in browser memory and clear on refresh.

## Optional live triage

Only the owner should perform real provider tests. Put keys in a local `.env` file, never in the repository or incident body. Recreate the backend after changing environment settings. The scope here is the saved incident queue. Separate pre-existing intelligence, TAXII and scheduled import workflows are configured independently.

| Setting | Behavior |
|---|---|
| `TRIAGE_LIVE_ENABLED=false` | Default. Reject provider requests and public article import. |
| `TRIAGE_DOMAIN_ALLOWLIST` | Comma-separated exact, approved public hostnames. Empty blocks all external domain lookups. Internal and reserved suffixes are excluded. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY` | Local credentials for respective services |
| `ABUSECH_AUTH_KEY` | ThreatFox, URLhaus and MalwareBazaar |
| `NVD_API_KEY`, `URLSCAN_API_KEY` | Optional authentication where supported |

An administrator or authorized member with write access can expand **Review lookup** or select at most five indicators from the batch panel. Each selected indicator can trigger multiple requests. Check plan quotas before approving. A blocked selection rejects the batch. URLs are compared locally to the first 5,000 entries of the downloaded OpenPhish feed. No URL is sent for that comparison. Approving its extracted domain separately does share the domain. Emails are excluded. Public IPs, hashes and CVEs may reveal investigation interests and require explicit approval.

| Evidence | Passive routing |
|---|---|
| Public IP | VirusTotal, AbuseIPDB, GreyNoise for IPv4, Shodan, URLhaus, ThreatFox, urlscan history |
| Approved domain | VirusTotal, ThreatFox, URLhaus, crt.sh, urlscan history, Verisign RDAP on .com and .net |
| URL | Bounded OpenPhish feed, local comparison only |
| File hash | VirusTotal, MalwareBazaar, ThreatFox |
| CVE | CISA KEV, NVD, FIRST EPSS |
| Registration | WHOIS reference opens a blank form. Only RDAP is automated. Some subdomains have no registration record. |
| Technique | Local MITRE Enterprise ATT&CK index |

The live client limits parallelism and response size, checks HTTPS destinations and disables redirects. A missing credential, denial, malformed response or timeout is not negative evidence. Provider terms, licensing and rate limits remain the operator's responsibility.

To import an approved public article, select **Threat report** and expand **Import a public research article**. The server accepts HTTPS paths on selected SentinelOne, Rapid7, CrowdStrike, Microsoft, CISA and Unit 42 sites. See the [exact path restrictions](../backend/app/triage/articles.py). The publisher receives a request for that URL. The parser ignores scripts and remote assets. Redirects, parameters, fragments, login pages requiring interaction and JS-only sites may prevent import. Paste reviewed text in that case.

## Reproduce the checks

Run the [project validation commands](../README.md#validate) with the dev dependencies installed. The backend tests use temporary SQLite databases and mock provider transports. Keep real credentials out of tests.

For end-to-end checks use a disposable Compose project and an empty database. The browser test creates an account, generates synthetic reports and records an analyst decision. Run it from the repository root with Chromium installed. A running Angular server is required.

```bash
uv run --no-project --with playwright --with python-docx --with reportlab python frontend/triage_smoke.py --port 4200
```

Add `--screenshots docs/images` only when refreshing the guide with synthetic data. The script blocks third-party browser requests. Separate backend tests assert outbound policy with fixture transports.

| Check | Expected result |
|---|---|
| Alembic upgrade from an empty PostgreSQL database, then `alembic check` | Head `20261223_0013` with no pending schema differences |
| Backend tests | Record ownership, membership, duplicate handling, stale decisions, snapshots, file limits, fixture separation, provider policy and existing regressions pass |
| Angular unit tests and production build | Queue, navigation, source grouping, spreadsheet-safe CSV, ATT&CK export and existing tests pass |
| Chromium walkthrough | Sign in, load 12 records, see a score of nine on INC-421, inspect maps, simulate a skill, record a decision, upload PDF/DOCX/JSON/TXT, sign in again and recover history |
| [Example submissions](TRIAGE.md#reproduce-a-shared-destination) | The two files share a destination host. Importing the same ticket a second time reopens its original record. |
| Runtime boundary | No real provider credentials, active destination visits, live SOAR actions or automatic verdict-driven closures |

## What the 2.0 checks verified

- All 142 backend tests and 31 Angular tests passed. The Angular production build succeeded. The backend run emitted one Starlette deprecation warning about the test client's use of `httpx`.
- Ruff and mypy passed. The backend wheel contains the document worker, scoring code, 691 Enterprise ATT&CK entries and MITRE license.
- Empty PostgreSQL 16 and 17 databases upgraded to the current revision. Alembic found no pending schema changes.
- On PostgreSQL 17, two users submitted a decision against the same revision concurrently. One received HTTP 200 and the other received HTTP 409. The history contained a single decision. The second user could see only shared records after authorization and lost access after revocation. Viewers and hunters could not close an incident.
- Chromium exercised the production Angular build and the development proxy. The walkthrough checks the queue, investigation and map for horizontal overflow at 390 pixels and captures the desktop views at 1440 pixels.

Both application images built successfully. The cloud runner's 8 GB filesystem filled while Docker's VFS driver copied the image layers during startup. For the running Compose test, the database used the same PostgreSQL 17 files in a single layer and the Node 24 container used the project's installed npm dependencies via a bind mount. The backend used its built image. The proxy reached the API and PostgreSQL, and the browser walkthrough passed. A complete startup with the default image layers and dependency volume still needs a host with more disk space.

## Before deployment

This is a local demonstration build. The tests do not measure field accuracy, prove source independence, establish provider availability or certify production isolation.

| Stage | Validation needed |
|---|---|
| 2.0 pilot | Evaluate labeled incidents and reports. Track false positives, missed threats, insufficient evidence and analyst time by severity. Compare approved provider responses with their original records. |
| Organization skills | Version each organization's rules and replay them against approved examples. Compare suggested and actual decisions. Keep the simulation switch off by default and retain human control. |
| SOAR integration | Test read-only ingestion in a separate tenant first. Verify identity, ticket deduplication, retry behavior, audit logs and recovery before enabling any approved write-back. |

Before using employee or client data, restrict registration, isolate tenants and document workers, review data retention and egress, and validate contracted sources under authorized accounts.
