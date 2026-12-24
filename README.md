# TriageLens

TriageLens 2.0 is a threat intelligence and incident triage platform in development. Analysts review evidence and decide how to handle each investigation. Response execution is dry-run only.

The implementation reports retain their original iteration numbers. Existing PostgreSQL database and role names remain unchanged so local deployments can reuse their data.

## Try TriageLens 2.0

The [analyst walkthrough](docs/TRIAGE.md) shows how to investigate a ticket and explain a score. The [validation guide](docs/VALIDATION.md) covers the checks, data handling and opt-in provider settings.

1. Start the app using Docker Compose below. Open **Incidents & reports** at `/`, then sign in or create a local account.
2. Select **Open incident queue**, then **Load 12 demo records**. If you have workspace records already, select **Demo library** first.
3. Open **INC-421** for a simulated phishing investigation. Compare **Relationships** with **Threat map**. Open **INC-422** to try the optional skill and record a human decision.
4. Select **New investigation** to analyze text, JSON, TXT, PDF or DOCX. Try the [sample ticket](docs/examples/mail-alert.txt) and [sample report](docs/examples/billing-report.json). Saving retains the reviewed text on the server. External enrichment is disabled by default.
5. [Verify a workspace P4 incident](docs/TRIAGE.md#verify-a-workspace-incident) with synthetic inventory and change records. Watch the recommendation update while the decision stays pending.

![The TriageLens incident queue showing simulated alerts and threat reports](docs/images/queue.png)

**Quick check** at `/triage` is a separate, browser-only scratchpad. It needs no account. The two examples have local simulated verdicts. Navigating away clears the review. The authenticated workspace stores records, evidence snapshots and analyst decisions across sign-ins.

## What works

- FastAPI, PostgreSQL, Alembic, JWT authentication, Argon2 password hashing, and triage roles for administrators, analysts, hunters and viewers.
- A registry of 106 intelligence sources and import methods with explicit implementation and health states.
- Canonical entity normalization, deduplicated collection, provider records, observations, and evidence.
- A verified CISA KEV lookup and scheduled-feed connector plus fixture-tested VirusTotal, OTX, ThreatFox, URLhaus, MalwareBazaar, MISP, CVE.org, NVD, OSV, and MITRE ATT&CK adapters.
- Fixture-tested Shodan, Censys, GreyNoise, AbuseIPDB, RDAP, crt.sh, and passive-only urlscan.io adapters with explicit plan, quota, attribution, and interpretation limits.
- Bounded Feodo Tracker and OpenPhish subscriptions with cache controls, malformed-record quarantine, canonical deduplication, and durable run ledgers.
- Deterministic five-step investigation plans with request, runtime, entity, graph, report, and zero-cost budgets.
- Resumable and idempotent investigation execution, immutable analyst decisions, evidence-backed findings, and separate confidence dimensions.
- Provenance-aware evidence reconciliation that separates independent corroboration, shared upstream reporting, contextual observations, and conflicts without inventing probability scores.
- Claim-aligned reconciliation that prevents evidence in unrelated analytical dimensions from being counted as corroboration or contradiction.
- Bounded relationship graphs and contextual similarity with an explicit attribution limitation.
- Evidence-gated Sigma, SPL, and KQL candidates with test and production validation states.
- Cases, tasks, immutable audit events, nine seeded playbooks, approval gates, and dry-run-only response execution.
- Scheduled monitoring objectives that distinguish baselines, duplicate results, and actionable material changes.
- A responsive Angular workspace for every phase, including Cytoscape graph exploration.
- A light/dark theme that follows the initial system preference, persists analyst choice, and keeps graph rendering theme-aware.
- A `Ctrl/⌘ K` command palette and a security-console dashboard whose charts use observed API metrics rather than invented trends.
- Authenticated manual STIX 2.1 bundle import for eight IoC types, with partial-result reporting, markings, confidence, provenance, audit events, and idempotent persistence.
- Durable import batches, filterable history, and per-object outcomes that link accepted records to evidence lineage while retaining rejected or skipped content for review.
- Reproducible pre-import filters for observable type, confidence, `valid_from` window, and required markings, with separate filtered counts and saved criteria.
- Analyst-controlled evidence promotion with polarity, bounded claims, uncertainty notes, reviewer attribution, immutable audit history, and promoted/unreviewed batch filters.
- Administrator-controlled TAXII 2.1 discovery, collection authorization, manifests, pagination, scheduling, `added_after` cursors, and durable run history. Credentials are referenced by backend environment-variable name and are never sent to the browser.
- Scheduled enrichment policies with explicit entity/source allowlists, per-run budgets, source outcome ledgers, observation lineage, and a strict boundary between enrichment and analyst-reviewed evidence.
- Disabled-by-default TAXII export policies that require write authorization, marking allowlists, reviewed evidence, immutable payload hashes, approval by a different administrator, and audited delivery receipts.
- Administrator-controlled CISA KEV subscriptions with explicit cadence and record budgets, durable per-record outcomes, canonical deduplication, source health, scheduling, and manual collection.
- Administrator-triggered bounded source tests that update health without persisting test intelligence, expose configured credential names without values, and reject unsupported entity types.

CISA KEV, MITRE ATT&CK, Feodo Tracker, and OpenPhish are marked as public-feed supported. Credential-based adapters remain `IMPLEMENTED_AWAITING_KEY` until the owner supplies keys and runs bounded tests. NVD, OSV, CVE.org, and passive infrastructure adapters remain conservatively scaffolded until bounded live validation. Google Safe Browsing is terms-restricted, and other catalogue entries stay conservative until their access and connector behavior are verified. Demonstration evidence is opt-in and remains labelled throughout the system.

## Run with Docker Compose

```bash
test -f .env || cp .env.example .env
# Set APP_SECRET_KEY in .env to a long random value.
docker compose up --build
```

The standard setup uses each image's trusted public certificates. If you use a managed HTTPS proxy, see the [optional CA bundle](docs/VALIDATION.md#managed-https-proxies).

Open the Angular app at `http://localhost:4200`, the API at `http://localhost:8000`, and the OpenAPI documentation at `http://localhost:8000/api/docs`. The PostgreSQL credentials in `compose.yaml` are for local development only.

The first registered account becomes the workspace administrator. Later accounts receive the analyst role. Tokens are kept in browser memory and are cleared by refresh or sign-out.

## Run locally

Local development uses Python 3.12+, [uv](https://docs.astral.sh/uv/), Node.js 24+, npm 11+, Docker and Docker Compose. For PDF, DOCX and article parsing, run the backend in the Linux container or on Linux with `libseccomp2` installed. Other hosts support pasted text, TXT and JSON.

```bash
cd backend && uv sync --extra dev --frozen && cd ..
cd frontend && npm ci && cd ..
docker compose up -d db
cd backend
DATABASE_URL=postgresql+asyncpg://threatlens:threatlens@localhost:5432/threatlens uv run alembic upgrade head
DATABASE_URL=postgresql+asyncpg://threatlens:threatlens@localhost:5432/threatlens APP_SECRET_KEY=local-development-secret uv run uvicorn app.main:app --reload
```

In another terminal:

```bash
cd frontend
npm start
```

To use provider credentials locally, put them in the Git-ignored root `.env` and launch the backend with `uv run --env-file ../.env uvicorn app.main:app --reload` while overriding `DATABASE_URL` as above. The Angular development server proxies `/api` to FastAPI.

## Validate

```bash
cd backend
uv run --extra dev ruff check .
uv run --extra dev mypy app
uv run --extra dev pytest -q
DATABASE_URL=postgresql+asyncpg://threatlens:threatlens@localhost:5432/threatlens uv run alembic check
cd ../frontend
npm test -- --watch=false
npm run build
cd ..
docker compose config --quiet
```

## Repository structure

```text
backend/                  FastAPI, SQLAlchemy, Alembic, connectors, engines, and tests
frontend/                 Angular analyst application
docs/implementation/      Architecture, data model, testing, and phase reports
docs/SOURCE_MATRIX.md      Truthful provider inventory
compose.yaml              PostgreSQL and development services
.env.example              Non-secret configuration and credential checklist
```

See the [2.4 dimension-alignment report](docs/implementation/ITERATION_2_4_DIMENSION_ALIGNMENT.md), [2.3 cross-validation report](docs/implementation/ITERATION_2_3_CROSS_VALIDATION.md), [post-Phase-2 plan](docs/implementation/POST_PHASE_2_PLAN.md), [2.2 extended-ecosystem report](docs/implementation/ITERATION_2_2_EXTENDED_ECOSYSTEM.md), [Wave 10 completion report](docs/implementation/WAVE_10_REPORT.md), [interoperability backlog](docs/implementation/INTELLIGENCE_INTEROPERABILITY_BACKLOG.md), [Phase 3–8 report](docs/implementation/PHASE_3_8_REPORT.md), [architecture](docs/implementation/ARCHITECTURE.md), [data model](docs/implementation/DATA_MODEL.md), [testing strategy](docs/implementation/TESTING_STRATEGY.md), and [source matrix](docs/SOURCE_MATRIX.md).
