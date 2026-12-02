# DWIO — Dark Web Intelligence Orchestrator

MVP proof of concept that adds dark-web threat intelligence to an existing honeypot
platform. It collects indicators from public feeds and simulated forum posts,
normalizes and scores them, correlates them with honeypot telemetry, raises alerts,
and blocks confirmed attackers only after human approval.

```
Collect feeds ──▶ Extract & normalize ──▶ Enrich & score ──▶ Correlate honeypot logs
                                                                      │
                       Audit log ◀── Block / unblock ◀── Human approval ◀┘
```

## Features

- **Collection** — Feodo, ThreatFox and a simulated dark-web forum; raw items are
  persisted and deduplicated per source.
- **Extraction** — refanging (`45[.]12[.]33[.]9`, `hxxp://`), private/reserved IP
  rejection, category/actor/ATT&CK keyword mapping, upsert on `(type, value)`.
- **Enrichment** — pluggable AbuseIPDB and GreyNoise providers with a TTL cache.
  Providers are skipped automatically when API keys are absent.
- **Scoring** — deterministic weighted evidence with a stored breakdown. Decision
  bands: `stored` (0–39), `watch` (40–69), `flagged` (70+). Allowlisted values are
  always score 0.
- **Correlation** — matches honeypot attacks to known IoCs, links events, bumps hit
  counts, re-scores and maintains one open alert per IoC.
- **Response** — analyst approves, rejects or allowlists alerts. Blocking goes
  through a swappable `PlatformAdapter` (mock by default), with allowlist checks,
  `block_actions`, unblock support and append-only audit entries.
- **Dashboard** — React/Vite analyst UI for overview, alerts, IoC explorer, honeypot
  matches, blocks, allowlist, sources and scoring settings.
- **Scheduler** — APScheduler jobs for collection, correlation and periodic
  enrichment/rescoring.
- **STIX export** — `GET /api/v1/export/stix` returns a STIX 2.1 bundle of
  `flagged` and `blocked` indicators.

## Tech stack

FastAPI · SQLAlchemy 2 · Alembic · SQLite (dev) / PostgreSQL (Docker) ·
Pydantic v2 · APScheduler · React 18 · Vite · Tailwind · TanStack Query · Axios.

## Quickstart (local)

```bash
cp .env.example .env            # optional: add provider keys; mock defaults are fine

cd backend
python -m venv .venv && .venv\Scripts\activate     # Windows
# source .venv/bin/activate                        # macOS/Linux
pip install -r requirements.txt
alembic upgrade head
python -m app.seed
uvicorn app.main:app --reload                      # http://localhost:8000/docs

cd ../frontend
npm install
npm run dev                                        # http://localhost:5173
```

Default API key is `change-me` (header `X-API-Key`). The dashboard reads
`VITE_API_KEY` and defaults to `change-me`. Set `SCHEDULER_ENABLED=false` if you
only want manual triggers.

## Quickstart (Docker)

```bash
cp .env.example .env
docker compose up --build
# API: http://localhost:8000/docs
# UI:  http://localhost:5173
```

Compose starts PostgreSQL, runs migrations + seed, launches the API with the
scheduler enabled, and serves the built dashboard through nginx (which proxies
`/api` to the API container).

## Demo walkthrough (UI or curl)

1. **Collect** — Overview → *Run collection*, or `POST /api/v1/collect/run`.
   The simulated forum adds ~10 IoCs including `45.12.33.9` (Emotet C2).
2. **Inspect** — IoC Explorer → select `45.12.33.9`. See sources, sightings,
   score breakdown and status `watch`.
3. **Correlate** — Honeypot Matches → *Sync platform & correlate* (or simulate an
   attack from `45.12.33.9`). The sample telemetry contains 12 matching events
   across HP-01/02.
4. **Alert** — Alerts shows the raised alert; open it to see hits, ports, attack
   types and the score breakdown (honeypot evidence lifts it to ~48–90 depending
   on sources).
5. **Approve** — Enter an analyst name and approve. Status becomes `blocked`, a
   `block_actions` row is stored and the mock platform call is shown.
6. **Unblock** — Blocks → *Unblock* reverses it (`unblocked`) and closes the alert.
7. **Safety check** — Try approving an alert for allowlisted `8.8.8.8`: the API
   returns `403 IP_ALLOWLISTED` and records a refused block action.
8. **Tune** — Settings changes thresholds/weights (audit-logged); Sources toggles
   feeds and triggers per-source collection.

Useful curl examples live in `docs/API_DOCUMENTATION.md`.

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `DATABASE_URL` | `sqlite:///./dwio.db` | SQLAlchemy database URL |
| `API_KEY` | `change-me` | Required `X-API-Key` |
| `SCHEDULER_ENABLED` | `true` | Start APScheduler jobs |
| `COLLECT_INTERVAL` / `CORRELATE_INTERVAL` / `RESCORE_INTERVAL` | 30 / 1 / 60 | Job cadence (minutes) |
| `ENRICHMENT_TTL_HOURS` | 24 | Provider cache TTL |
| `FLAG_THRESHOLD` / `WATCH_THRESHOLD` | 70 / 40 | Default decision bands (DB settings override) |
| `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY` | empty | Enable enrichers |
| `ABUSECH_AUTH_KEY` | empty | Auth-Key for abuse.ch feeds |
| `PLATFORM_ADAPTER` | `mock` | `mock` is implemented; `real` raises until wired |

Runtime thresholds/weights live in the `settings` table and are exposed through
`GET/PUT /api/v1/settings`.

## Project layout

```
backend/
  app/
    api/            FastAPI routers (health, sources, collect, iocs, honeypot,
                    alerts, blocks, allowlist, system)
    collectors/     BaseCollector plugins + runner/registry
    extraction/     extractor, normalizer, pipeline
    enrichment/     provider plugins + TTL service
    scoring/        pure engine, allowlist checks, persisted scoring
    correlation/    honeypot ingest/match/rescore
    alerts/         single-open-alert upsert + platform push
    adapters/       PlatformAdapter contract + mock
    models/         SQLAlchemy models
    scheduler.py    APScheduler jobs
  alembic/          migrations
  tests/            79 pytest tests
frontend/src/       React pages, hooks and components
docs/               requirements, architecture, schema, API, plan
```

## Tests & quality

```bash
cd backend
ruff check app tests
pytest -q
cd ../frontend
npm run build
```

Coverage includes refanging/private-IP rejection, deduplication, allowlist
scoring, corroboration, honeypot alerting, block refusal/failure paths, unblock
state transitions, allowlist CRUD, stats/settings, and API error shapes.

## Limitations

- The platform adapter and honeypot telemetry are **mock/simulated**. The contract
  is documented in `docs/API_DOCUMENTATION.md` for a real integration.
- Free enrichment providers are rate-limited; results are cached and providers
  without keys are skipped.
- `auto_block_enabled` is persisted/reserved — the MVP always requires human
  approval.
- SQLite is used for local development; production should use PostgreSQL.
- The scheduler is in-process; use a single API worker or an external scheduler
  when scaling horizontally.

## Next steps

- Implement the real platform adapter and ingest live honeypot events.
- Optional LLM-assisted extraction, STIX 2.1 export, score decay, /24 + ASN
  correlation, and auto-block above a high threshold with a kill switch.
- Add migrations for provider/weight tuning presets and alert notification channels
  (email/Slack/webhook).

See `docs/` for the full requirements, architecture, database schema, API contract
and phase plan.



## frontend
frontend : https://anti-ai-assignement.vercel.app/

## backend 
backend : https://anti-ai-assignement.onrender.com

## video explanation
demo : https://drive.google.com/file/d/15yn0GSmI7NDkqzlxQIIyVeatd0bdpB8v/view?usp=sharing
