<p align="center"><img src="static/img/logo-3d.svg" width="110" alt="ThreatLens logo"></p>

# ThreatLens: Cybersecurity Intelligence

*Real-time phishing URL detector*

ThreatLens is a web application that checks links for phishing warning signs. It runs 24 security checks on a URL and gives it a risk score from 0 to 100. These include **real-time threat intelligence**: live phishing blocklists (more than 150,000 known phishing sites), domain age from RDAP, and DNS. It also explains every check in plain language. The scanned page itself is **never opened**, so scanning a malicious link is safe.

*Information Security Lab Project*

## Features

| Page | What it does |
|---|---|
| **URL Scanner** | Scans one URL. Shows an animated risk gauge, the verdict, a colour-coded breakdown of the URL's parts, and all 20 checks (filter by flagged or passed). You can copy the report. |
| **Bulk Scan** | Scans up to 50 URLs at once. Paste them or load a `.txt`/`.csv` file. Shows a summary bar and a results table, and can export to CSV. |
| **History** | Lists past scans with search, a risk-level filter and paging. Opens a full report in a side drawer. Delete one scan, clear all, or export to CSV. |
| **Analytics** | Shows a risk-distribution donut, the most common warning signs, scan activity for the last 14 days, and the most scanned domains. |
| **How it works** | Explains the scoring method and the check categories, and documents the REST API. |

The app has a dark and a light theme, an animated network background and a radar hero. It also uses scan-step animations, staggered reveals, toasts and a responsive mobile layout. All motion respects the system's *reduce motion* setting.

## Real-time features

- **Live prediction:** the risk score and warning signs update as you type a URL.
- **Live threat feeds:** [Phishing Army](https://phishing.army) (aggregating PhishTank, OpenPhish, CERT.PL, urlscan.io and others) and the OpenPhish community feed. They download in the background, are cached in `instance/feeds/` and refresh every 2–4 hours. A match scores 100 and is labelled confirmed phishing.
- **Domain age:** the registration date comes from RDAP (rdap.org). Domains under 30 days old are a strong phishing signal.
- **DNS:** checks whether the host resolves, or points to a private address.
- **Live dashboard:** History, Analytics and Recent scans update instantly over Server-Sent Events (`/api/stream`) whenever a scan is added or deleted, from any tab or from the API.

Only the domain name is sent to rdap.org and DNS. Set `LIVE_CHECKS=0` in `.env` to turn all network lookups off.

## The checks

| Category | Checks |
|---|---|
| Threat intel (live) | Phishing blocklists, domain age (RDAP), DNS resolution |
| Connection | HTTPS, non-standard port |
| Domain | Raw IP host (including decimal/hex), punycode, high-abuse TLD (.xyz, .top, .tk …), many hyphens, deep subdomains, random-looking name, link shortener |
| Impersonation | Brand name on the wrong domain, lookalike spelling (g00gle, paypa1), fake domain hidden in a subdomain (`paypal.com.evil.ru`), brand + credential-bait combination (`paypal-login…/verify`), bait keywords, fake "https"/"ssl" wording |
| Structure | `@` trick, long URL, `//` redirect path, open redirect to another site, heavy percent-encoding, executable download (.exe, .apk …) |

Each failed check adds weighted points: **0–24 Low Risk**, **25–54 Suspicious**, **55+ High Risk**. A brand name or lookalike spelling on a domain the brand doesn't own is a strong signal (35–40 points). Combined with credential bait such as login or verify, it always reaches High Risk.

## Quick start (anyone, any computer)

You only need **Docker Desktop** (free, for Windows, Mac or Linux).

```bash
git clone https://github.com/TalhaAli384/phishing_url_detector.git
cd phishing_url_detector
docker compose up --build
```

Then open **http://localhost:3050**. This starts the app and a MySQL database together. Stop it with `Ctrl+C`; your scans are kept for next time.

## Run it for development

```bash
python3 -m venv .venv-mac          # on Windows: python -m venv .venv
source .venv-mac/bin/activate      # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
docker compose up -d               # start the MySQL database
python app.py
```

Then open **http://127.0.0.1:3050**.

### Database (MySQL)

Scans are stored in **MySQL 8.4**, which runs in Docker using `docker-compose.yml`:

```bash
docker compose up -d        # start MySQL on port 3350 (data is kept in a Docker volume)
docker compose down         # stop it (add -v to also delete all saved scans)
```

The connection settings are in `.env`:

```
DB_ENGINE=mysql
DB_HOST=127.0.0.1
DB_PORT=3350
DB_USER=phishguard
DB_PASSWORD=...
DB_NAME=phishing_detector
```

`schema.sql` creates the `scans` table when the container first starts, and the app also creates or upgrades it automatically.
To browse the data:

```bash
docker exec -it phishguard-mysql sh -c 'mysql -uphishguard -p"$MYSQL_PASSWORD" phishing_detector'
```

**Windows / your own MySQL server:** set `DB_HOST`, `DB_PORT=3306`, `DB_USER` and `DB_PASSWORD` to your server's values. Your previous Windows settings are saved in `.env.windows.backup`.
**No MySQL at all:** set `DB_ENGINE=sqlite` and scans go to `instance/phishguard.db` with no setup.

## Deploy for free (Render + TiDB Cloud)

1. **Database:** create a free *TiDB Cloud Starter* cluster at tidbcloud.com. It is MySQL-compatible and free up to 5 GB. Click **Connect**, create a password, create a database called `phishing_detector`, and copy the connection string. It looks like
   `mysql://USER:PASSWORD@gateway01.<region>.prod.aws.tidbcloud.com:4000/phishing_detector`
2. **App:** at render.com choose **New → Blueprint**, connect this GitHub repo, and paste the connection string as `DATABASE_URL`. Render builds the `Dockerfile` and gives you a public `https://….onrender.com` address.
3. The `scans` table is created automatically on first start.

Free-plan notes: the Render app sleeps after 15 minutes without visitors, and the first visit afterwards takes about a minute to wake it. The threat feeds download again each time it starts.

Any MySQL host works: set `DATABASE_URL` (or `MYSQL_URL`), plus `DB_SSL=true` for hosted databases. `DB_SSL_CA` can hold a CA certificate if the provider uses its own (e.g. Aiven).

## REST API

| Method | Endpoint | Body / query |
|---|---|---|
| POST | `/api/scan` | `{"url": "..."}` |
| POST | `/api/scan/bulk` | `{"urls": ["...", "..."]}` (max 50) |
| GET | `/api/history` | `?page=1&per_page=10&q=paypal&level=High%20Risk` |
| GET | `/api/history/<id>` | full report |
| DELETE | `/api/history/<id>` | delete one scan |
| DELETE | `/api/history` | clear all |
| GET | `/api/history/export.csv` | CSV download |
| POST | `/api/preview` | `{"url": "..."}`: instant rules-only prediction, not saved |
| GET | `/api/stats` | analytics data |
| GET | `/api/intel` | threat feed status |
| GET | `/api/stream` | live events (Server-Sent Events) |
| GET | `/api/health` | status check |

## Tests

```bash
pip install pytest
python -m pytest
```

## Project structure

```
app.py                 # dev server entry (port 3050)
wsgi.py                # production entry: gunicorn wsgi:app
docker-compose.yml     # local MySQL 8.4 database
Dockerfile             # production image (gunicorn)
render.yaml            # Render free deployment blueprint
phishguard/
  __init__.py          # app factory, security headers, error handlers
  analyzer.py          # the detection engine (rule checks + scoring)
  intel.py             # live threat intel: blocklist feeds, RDAP domain age, DNS
  events.py            # real-time event bus (Server-Sent Events)
  db.py                # MySQL (PyMySQL) / SQLite storage, stats
  routes.py            # pages + REST API
templates/             # Jinja pages (base layout, scanner, bulk, history, analytics, about)
static/css/style.css   # design system + animations
static/js/             # app.js (shared UI), scanner, bulk, history, analytics, report renderer
tests/test_app.py      # analyzer + API tests
```

## Limitations

This is an educational, rule-based tool. It does not check live blocklists or page content, so a clean result is not a guarantee. Always check the sender and type important addresses yourself.
