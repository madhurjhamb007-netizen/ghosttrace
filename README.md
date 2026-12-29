# GhostTrace

GhostTrace is a local **digital footprint intelligence** web application. It collects only **publicly available** information about a username, email address or domain, records every observation as an evidence-backed finding, correlates findings into an entity/relationship graph, and produces honest assessments and reports (JSON + PDF).

It is built for legitimate OSINT research, security awareness and education. It does not authenticate, bypass access controls, scrape private data, enumerate accounts, exploit anything or circumvent rate limits.

---

## What it does

| Investigation type | What is collected (public sources only) |
|---|---|
| **Username** | Checks 11 platforms with explicit public profile endpoints: GitHub, GitLab, Reddit, Hacker News, Keybase, Mastodon (mastodon.social), Docker Hub, DEV Community, Codeberg, Telegram and YouTube. A profile is **confirmed** only when a structured field or explicit page marker matches the username — never because an HTTP 200 was returned. Absent profiles are **unavailable**; blocked/ambiguous responses (e.g. a 403 or login wall) are **inconclusive**. Manual links for other platforms are shown for human verification and are not auto-checked. |
| **Email** | Syntax validation (IDN-aware, special-use domains rejected), provider/domain identification, MX records, and an optional breach check through an **authorized** API only when a key is configured (Have I Been Pwned or LeakCheck). No mailbox probing, login checks, recovery checks or enumeration. Without a key, the breach step is reported as **not configured** and explicitly listed as a limitation — never as a clean result. |
| **Domain** | Public DNS records (A, AAAA, NS, MX, TXT, SOA, CAA), SPF, DMARC, DNSSEC validation status, registration data via public RDAP, optional homepage metadata (title/description/redirects, SSRF-guarded), and the public TLS certificate (issuer, validity, SANs). |

### Findings are never bare booleans
Every finding stores: title, status, source name and URL, explanation, evidence excerpt, confidence score + label, collector, section, timestamp and raw structured data. Statuses are displayed separately and clearly:

- **Confirmed** — direct public evidence (e.g. matching JSON field, DNS record, RDAP statement).
- **Unavailable / Not found** — the source answered and the item is absent (e.g. NXDOMAIN for AAAA, no CAA record, no profile at that URL).
- **Inconclusive** — blocked, rate-limited, timed out or ambiguous; **not** evidence of absence.
- **Not configured** — an optional integration (e.g. breach API) has no key.
- **Error** — a collector failed unexpectedly; sanitized and reported without leaking secrets.
- **Informational** — neutral facts (e.g. registrar redaction, registry DNSSEC flag).

### Correlation and intelligence graph
Findings are correlated into typed entities and relationships. A relationship is created only with supporting evidence and is either **direct** or **inferred**:

- Username → confirmed profile → hosted domain (`has_public_profile`, `hosted_on`).
- Email → domain (`belongs_to_domain`), mail server (`uses_mail_server`), breach (`exposed_in`), provider reference-table inference (`mail_infrastructure_operated_by`, marked inferred).
- Domain → A/AAAA (`resolves_to`), nameservers (`uses_nameserver`), MX (`uses_mail_server`), TXT (`has_txt_record`), SOA (`has_soa_record`), CAA (`caa_authorizes`), SPF includes (`spf_includes`), TLS (`secured_by`), SAN overlap (`certificate_also_covers`, marked inferred), redirect target (`redirects_to`), registrar (`registered_with`), registrant organisation.

Inferred edges are drawn dashed and carry an explanation that they come from provider/certificate reference data and do **not** prove common ownership. GhostTrace never claims two accounts belong to the same person without evidence.

The interactive graph is rendered with **PyVis/vis-network** (library fully inlined, no CDN calls). Clicking a node opens an evidence panel with attributes, confidence, supporting findings (source, evidence, timestamp, explanation) and attached relationships. Graph documents are cached under `data/graphs/<id>.html`.

### Scoring — three separate measures, no arbitrary “risk %”
1. **Evidence confidence** — weighted mean confidence of findings that carry a numeric score (confirmed/unavailable weight 1.0, informational 0.75, inconclusive 0.5; errors and not-configured items are excluded). Labels: High ≥ 80, Medium ≥ 55, Low > 0, else n/a.
2. **Information completeness** — percentage of planned collectors that returned a usable observation. Blocked/failed collectors lower completeness; they do not imply absence.
3. **Potential exposure indicators** — discrete, evidence-linked observations with severity (high / medium / low / informational), e.g. a breach that included password data (high), TLS trust failure (high), missing SPF/DMARC (low), DMARC monitor-only (low/medium), expiring registration (medium/low), unsigned DNSSEC (informational), broad username footprint (informational only — **footprint size is never treated as maliciousness or risk**).

There is **no aggregate risk score or risk percentage**. Footprint counts (findings, entities, relationships, confirmed profiles, breaches found) are reported as descriptive statistics. Each report includes limitations and correlation notes.

### Reports
- **JSON** (`GET /api/investigations/<id>/report.json`) — schema `ghosttrace.report.v1`, containing metadata, summary, assessment, exposure indicators, sections grouping findings by status, findings, entities, relationships, sources/timestamps, correlation notes and limitations.
- **PDF** (`GET /api/investigations/<id>/report.pdf`) — generated with ReportLab (summary, profiles/findings grouped by section and status, domain information, connections, exposure indicators, confidence, sources & timestamps, limitations).
- Both have an in-browser preview at `/reports/<id>`.

### User interface
Dark navy/black responsive dashboard with cyan/violet accents, built with Bootstrap (vendored locally) and custom CSS:

- **Overview** (`/`) — history of recent investigations, statistics, integration status, empty state and quick actions.
- **New Investigation** (`/investigate`) — target type selector, live validation, optional breach-provider status, privacy/scope notes.
- **Investigation workspace** (`/investigations/<id>`) — streams progress while collectors run, renders findings progressively with confirmed vs unavailable vs inconclusive clearly distinguished, then shows the full assessment, exposure indicators and evidence sections when complete. Supports re-run (lineage recorded) and deleting live investigations.
- **Investigation History** (`/history`) — search, type/status filters, pagination, sample badges.
- **Intelligence Graph** (`/graph`) — investigation selector, legend, node/relationship/inferred counts and embedded interactive graph.
- **Reports** (`/reports`, `/reports/<id>`) — completed investigations, report preview, JSON/PDF downloads.

### Synthetic sample data
`python -m ghosttrace.cli seed-sample` (or the button/link shown in empty states) inserts **three synthetic sample investigations** (username `sample_researcher`, domain `sample-studio.example`, email `researcher@sample-mail.example`). They use reserved `.example` identifiers, are flagged `is_sample = 1`, carry the source prefix `SAMPLE DATA (synthetic) — not live intelligence`, and are processed through the real correlation → graph → scoring → report pipeline.

- Samples are **never auto-seeded** and never presented as live results.
- They are labelled everywhere: history, dashboard, investigation page, graph title/legend, report preview, JSON and PDF.
- Dashboard/API statistics **exclude samples**; live and sample counts are shown separately.
- `clear-sample` removes them.

---

## Quick start

Requirements: Python 3.10+ (developed and tested on 3.10), pip/venv. Network access is required for live investigations (DNS, RDAP, HTTPS); nothing else needs to be installed.

```bash
git clone https://github.com/madhurjhamb007-netizen/ghosttrace.git
cd ghosttrace

# 1. Virtual environment and dependencies
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Optional configuration
cp .env.example .env      # edit if you want a port, API keys, etc.

# 3. Seed the clearly-labelled synthetic samples (optional)
.venv/bin/python -m ghosttrace.cli seed-sample

# 4. Run the web app (default http://127.0.0.1:5000)
.venv/bin/python run.py
# or
.venv/bin/python -m ghosttrace.cli serve
```

Then open <http://127.0.0.1:5000>.

A fresh clone has no `data/` directory — it is created on first run. To reset to an empty database, stop the app and remove `data/ghosttrace.db*` and `data/graphs/`; the schema is recreated on the next start.

## Demo

A 7-second screen capture of the running app is available at [`demo/ghosttrace-demo-7s.mp4`](demo/ghosttrace-demo-7s.mp4).

[![GhostTrace demo poster](demo/ghosttrace-demo-poster.png)](demo/ghosttrace-demo-7s.mp4)

### CLI

```bash
.venv/bin/python -m ghosttrace.cli init-db
.venv/bin/python -m ghosttrace.cli seed-sample
.venv/bin/python -m ghosttrace.cli clear-sample
.venv/bin/python -m ghosttrace.cli list [--live-only] [--limit 20]
.venv/bin/python -m ghosttrace.cli investigate domain example.com
.venv/bin/python -m ghosttrace.cli investigate username torvalds
.venv/bin/python -m ghosttrace.cli investigate email user@example.com
.venv/bin/python -m ghosttrace.cli export <inv_id> --format pdf --out report.pdf
.venv/bin/python -m ghosttrace.cli export <inv_id> --format json --out report.json
.venv/bin/python -m ghosttrace.cli serve [--host 127.0.0.1] [--port 5000]
```

Use the global `--base-dir` flag before the subcommand (for example `python -m ghosttrace.cli --base-dir /tmp/gt list`) if you want to run against another working directory.

---

## Configuration (environment variables / `.env`)

All keys are optional; see `.env.example`. Secrets are read only from the environment and are never written to the database, logs, API responses, templates, reports or error messages.

| Variable | Default | Purpose |
|---|---|---|
| `GHOSTTRACE_SECRET_KEY` | local development key | Flask session secret. Set a random value in `.env` for real use. |
| `GHOSTTRACE_HOST` / `GHOSTTRACE_PORT` | `127.0.0.1` / `5000` | Bind address for `run.py` / `serve`. |
| `GHOSTTRACE_DEBUG` | `0` | Flask debug mode (off by default). |
| `GHOSTTRACE_DATA_DIR` | `./data` | Directory for SQLite DB and cached graph files. |
| `GHOSTTRACE_DB_PATH` | `<data>/ghosttrace.db` | Explicit SQLite path. |
| `GHOSTTRACE_BREACH_PROVIDER` | `auto` | `auto` / `hibp` / `leakcheck` / `none`. |
| `HIBP_API_KEY` | — | Have I Been Pwned API v3 key (authorized breach check). |
| `LEAKCHECK_API_KEY` | — | LeakCheck API v2 key (Pro plan needed for the query endpoint). |
| `GITHUB_TOKEN` | — | Optional token: only raises the public GitHub API rate limit (60 → 5000 req/h). A fine-grained token with no scopes is enough. Never required. |
| `GHOSTTRACE_DNS_RESOLVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Comma-separated DNS resolvers; validating public resolvers let GhostTrace read the DNSSEC AD flag. |
| `GHOSTTRACE_HTTP_TIMEOUT` / `GHOSTTRACE_CONNECT_TIMEOUT` | `8` / `4` | Per-request timeouts (seconds). |
| `GHOSTTRACE_MAX_WORKERS` | `6` (capped at 16) | Parallel collectors. |
| `GHOSTTRACE_WEB_PROBE` | `1` | Set `0` to skip the domain homepage metadata probe. |
| `GHOSTTRACE_RDAP_BASE` | `https://rdap.org` | RDAP bootstrap base URL. |
| `GHOSTTRACE_USER_AGENT` | `GhostTrace/1.0 (public OSINT research tool)` | User-Agent sent to public services. |

Placeholder-like values (`changeme`, `change-me`, `none`, `null`, empty) are treated as unset by the secret loader; a placeholder `GHOSTTRACE_SECRET_KEY` falls back to a generated local development key rather than signing sessions with a known value.

---

## REST API

All API routes are under `/api`. Errors return JSON `{"error": "..."}` (plus `field` where relevant). State-changing requests (`POST`/`DELETE`) from a different `Origin` are rejected with 403 as a local-tool CSRF guard; the UI and curl/scripts without an `Origin` header work normally.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Liveness + database check (`503` with `status: degraded` if DB unavailable). |
| GET | `/api/config` | Version and safe integration status (never key values). |
| GET | `/api/stats` | Aggregate statistics across **live** investigations (samples counted separately and excluded from other metrics). |
| POST | `/api/validate` | `{type, value}` → `{valid, normalized}` or `{valid: false, error, field}`. |
| POST | `/api/investigations` | `{type, value}`; validates and queues a live investigation, returns `202` with `id`, `url`, `api_url`. |
| GET | `/api/investigations` | List; query `type`, `status`, `q`, `limit` (≤100), `offset`, `include_sample=0`. |
| GET | `/api/investigations/<id>` | Full bundle: investigation, findings, entities, relationships, assessment, limitations, correlation notes, section titles, status groups. |
| GET | `/api/investigations/<id>/progress` | Poll object: status, progress percent/done/total/stage, findings count, assessment readiness. |
| DELETE | `/api/investigations/<id>` | Delete an investigation and its cached graph (`409` if still queued/running). |
| POST | `/api/investigations/<id>/rerun` | Start a fresh run of a completed/failed investigation; returns the new id and `rerun_of` lineage. |
| GET | `/api/investigations/<id>/graph` | Graph data: nodes, edges, stats, groups. |
| GET | `/api/investigations/<id>/graph/html` | Self-contained interactive graph HTML (inline iframe-friendly). |
| GET | `/api/investigations/<id>/report.json` | JSON report (`?inline=1` for in-browser display). |
| GET | `/api/investigations/<id>/report.pdf` | PDF report (`?inline=1` for in-browser display). |

Pages: `/`, `/investigate`, `/history`, `/investigations/<id>`, `/graph`, `/reports`, `/reports/<id>`.

Example:

```bash
curl -s -X POST http://127.0.0.1:5000/api/investigations \
  -H 'Content-Type: application/json' \
  -d '{"type":"domain","value":"example.com"}'
# → {"id":"inv_...","status":"queued","url":"/investigations/inv_...","api_url":"/api/investigations/inv_..."}
curl -s http://127.0.0.1:5000/api/investigations/<id>/progress
curl -s -o report.pdf http://127.0.0.1:5000/api/investigations/<id>/report.pdf
```

---

## Architecture

```
run.py                          WSGI entry point (`python run.py`)
requirements.txt                Python dependencies
.env.example                    Documented configuration template
ghosttrace/
  __init__.py                   Flask app factory, Jinja filters, error handlers, DB init
  config.py                     Environment-driven Settings + integration status
  models.py                     Enums, Finding, confidence/status labels, helpers
  validation.py                 Username / email / domain validation & normalisation
  safe_http.py                  SSRF-guarded HTTP client (IP policy, redirect re-check, size cap, timeouts, header stripping)
  dns_utils.py                  dnspython wrapper (DNSSEC AD flag, structured records)
  tls_probe.py                  TLS certificate inspection (stdlib ssl/socket)
  providers.py                  Email-provider reference table and DNS-derived provider hints
  collectors/
    base.py                     Collector task/context primitives, safe error findings
    platforms.py                Username platform definitions + manual links
    username.py                 Platform checks (confirmed/unavailable/inconclusive logic)
    email.py                    Syntax, provider, MX, authorized breach check
    dns_records.py              A/AAAA/NS/MX/TXT/SOA/CAA, SPF, DMARC, DNSSEC
    registration.py             Registrar / lifecycle / registrant / secure-DNS findings
    domain.py                   Homepage metadata + redirects, TLS, web probe
  integrations/
    rdap.py                     RDAP lookup (SSRF-safe, redirect-handled)
    breach.py                   HIBP / LeakCheck clients (only when key configured)
  investigation.py              Orchestrator: create, thread pool, progress, finalize
  correlation.py                Entity/relationship builder with direct vs inferred edges
  scoring.py                    Evidence confidence, completeness, exposure indicators, limitations
  graph.py                      PyVis graph data/HTML generation, evidence panel, caching
  report.py                     Bundle, JSON report, ReportLab PDF report
  db.py                         SQLite (WAL) schema and queries with DatabaseError wrapping
  sample_data.py                Synthetic sample investigations (clearly labelled)
  cli.py                        Flask CLI-independent command line interface
  api/routes.py                 REST API blueprint + same-origin guard + error handlers
  views.py                      Server-rendered page routes
  templates/                    Jinja2 templates (Bootstrap dark UI)
  static/css/app.css            Custom styling
  static/js/app.js              Toasts, fetch helpers, form behaviour
  static/vendor/                Vendored Bootstrap 5.3.3 CSS/JS (no CDN dependency)
tests/                          pytest suite (offline, via injected fakes)
data/                           Runtime SQLite DB and cached graph HTML (local state)
```

### Design and security notes

- **No fabricated OSINT.** Nothing is synthesized at runtime; missing keys produce `not_configured`, blocked responses produce `inconclusive`. Injected fakes are used only in tests.
- **SSRF protection** in `safe_http.py`: only http/https, no credentials in URLs, DNS-resolved IPs checked against private/loopback/link-local/reserved/multicast ranges (IPv4 and IPv6), redirect hops re-validated, response size cap, connect/read timeouts, sensitive headers (`Authorization`, `Cookie`, …) stripped when a redirect changes host.
- **Least privilege / privacy**: no login attempts, no recovery flows, no scraping behind auth, no brute force, no rate-limit evasion. RDAP requests are standard public lookups; breach data is queried only through a user-supplied authorized key and raw breach contents are not persisted beyond the structured metadata shown.
- **Input validation**: max lengths, character rules, PSL-backed domain validation via bundled tldextract snapshot (no network call), IDN handling, URL inputs reduced to hostnames, IP literals and special-use domains rejected for targets.
- **SQL injection**: all queries use parameterized statements; `LIKE` wildcards in search are escaped. SQLite errors are wrapped in `DatabaseError` so stack traces/SQL never reach clients.
- **XSS**: Jinja autoescaping on; graph HTML escapes node/edge labels and neutralises `</script` sequences inside inlined PyVis JSON; dynamic DOM in the evidence panel uses text content/escaping.
- **Secrets**: never returned by `/api/config`, never included in findings/exceptions/bundles/logs; collector exception messages are logged by type only and the error finding contains a fixed explanation. `GITHUB_TOKEN` is sent only to `api.github.com`; `HIBP_API_KEY` only to `haveibeenpwned.com`; `LEAKCHECK_API_KEY` only to `leakcheck.io`.
- **Robustness**: each collector is wrapped; a single failure becomes an explicit `error` finding and the investigation still completes. Whole-run failures are recorded with sanitized messages. SQLite uses WAL + busy timeout; interrupted runs from a previous process are marked failed on startup. Missing pages/IDs return JSON 404 for the API and a styled 404 page for the UI. Database outages return 503 JSON.

---

## Testing

The suite is fully offline: `tests/conftest.py` injects `FakeHttp`, `FakeDns`, `FakeTls` and settings pointing at a temporary directory, so no live network calls are made by pytest.

```bash
cd ghosttrace
.venv/bin/pytest -q
```

Coverage highlights:

- `tests/test_validation.py` — username/email/domain normalisation, IDN, URL/IP/special-use rejection, length and injection cases.
- `tests/test_safe_http.py` — SSRF policy (private/loopback/link-local/IPv6-mapped), redirect re-validation, header stripping, size caps, timeout/error mapping.
- `tests/test_collectors.py` — platform detection kinds and confirmed/unavailable/inconclusive statuses, provider table, MX/SPF/DMARC/DNSSEC, RDAP parsing, TLS/web probes, HIBP and LeakCheck success/empty/unauthorized/rate-limited/error paths.
- `tests/test_pipeline.py` — correlation entities/relationships (direct vs inferred, only confirmed profiles linked), scoring weights and indicator rules, limitations text, no-risk-score guarantees.
- `tests/test_outputs.py` — graph data/HTML (self-contained, inferred dashes, XSS-safe labels/title, evidence panel), JSON report schema/ordering/honesty, PDF generation for all samples and minimal bundles, sample-source labelling.
- `tests/test_app.py` — database CRUD/errors/escaping, orchestrator end-to-end with fakes (username, domain, email with/without breach key), collector exception handling, secret non-disclosure, API validation/status codes/CSRF guard/404/405/409/503, full sync lifecycle (create → progress → bundle → graph → JSON/PDF → rerun → delete), all UI pages including empty/failed/running/sample states, sample seeding idempotency and stats exclusion, CLI commands, settings environment parsing.

Last full run at delivery: **271 passed**.

Manual live verification was also performed with real network access: username `torvalds` (4 confirmed profiles, 1 inconclusive 403 from Reddit), domain `example.com` (13 DNS/RDAP/web/TLS findings, 13 entities, 14 relationships, 100% completeness, no exposure indicators), email (provider/MX findings, breach `not configured` without a key), and a running Flask server handling POST → progressive polling → completed bundle → pages → graph HTML → JSON/PDF export without errors. The server log contained no exceptions.

---

## Limitations

- **Public sources only and point-in-time.** DNS records, profiles, certificates and registrations change; results reflect what was observable during collection. No historical archives.
- **Platform coverage is intentionally limited to 11 auto-checked username sites**; many popular sites (npm, PyPI, Twitch, Instagram, …) are listed only as manual verification links because they block unauthenticated lookups or require JS. A generic HTTP 200 is never treated as proof of a profile.
- **403/rate limits are inconclusive, not negative.** Reddit and some platforms frequently return 403/429 from datacenter IPs; GhostTrace reports that honestly rather than bypassing it.
- **Breach exposure requires an authorized third-party API key** (HIBP or LeakCheck). Without one, no breach check occurs and the UI/report explicitly says the check was not configured. LeakCheck's v2 query endpoint requires a paid plan. Breach metadata completeness depends on the provider.
- **Email findings do not confirm mailbox existence or ownership**; MX/provider data describes the domain's mail infrastructure, not that a specific person uses the address.
- **Correlation is evidence-scoped.** Shared hosting, nameservers, certificate SANs, CDNs or a reused username do not prove common ownership or identity; inferred edges are labelled as such and should not be read as attribution.
- **RDAP data varies by registry.** Many registrars redact registrant details; redaction is reported as informational, and non-RDAP ccTLDs may return lookup failures.
- **DNSSEC status depends on the resolver.** With the system resolver or a non-validating resolver the AD flag may be unavailable and DNSSEC status is reported as unknown/inconclusive; signed-but-unvalidated is distinguished from unsigned where possible.
- **Homepage metadata probe is shallow** (HTML title/description/redirects) and does not execute JavaScript; sites that are JS-only or block bots may be inconclusive. It can be disabled with `GHOSTTRACE_WEB_PROBE=0`.
- **TLS inspection uses the system trust store and Python's certificate parsing**; exotic certificate chains or client-auth-only endpoints may be inconclusive. It does not perform vulnerability scanning.
- **Single-node local tool.** Flask's development server is intended for local use; for shared deployment place it behind a production WSGI server and authentication. The background runner uses in-process threads, so investigations that are running when the process stops are marked failed on restart and must be re-run.
- **No user accounts or access control** by design; the same-origin guard is CSRF hardening for local use, not authentication.
- **SQLite** is suitable for local/single-process use; heavy concurrent use would require a different database layer.
- **Exposure indicators are rule-based observations, not a security audit or risk verdict.** No threat intelligence, credential stuffing checks, social-media scraping or deep-web sources are included.
- **Sample data is synthetic** and must never be interpreted as real intelligence. Live results from third-party public services are subject to those services' terms and availability.

---

## Ethics and responsible use

Use GhostTrace only for lawful, authorized and privacy-respecting research: checking your own footprint, security awareness, brand/domain hygiene, or assessments where you have a legitimate basis. Do not use it to harass, stalk, dox, target individuals, or attempt unauthorized access. Respect applicable laws (GDPR/CCPA and similar), platform terms of service, and third-party API terms. Rate limits are honored; GhostTrace includes no mechanism to evade them.
