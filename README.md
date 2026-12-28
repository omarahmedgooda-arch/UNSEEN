<div align="center">

# UNSEEN

**See the unseen.**

External attack surface and OSINT exposure platform. It maps a domain's public footprint,
checks if an email was in a known breach, scores the risk, and gives a fix list with evidence you can verify.

**[Open the live site](https://unseenscan.duckdns.org)** · [Screens](#screens) · [Backend](#backend) · [Run it](#run-it-on-your-computer)

<a href="docs/video/unseen-video.mp4?raw=true"><img src="docs/video/preview.webp" width="820" alt="UNSEEN video, silent preview"></a>

**[Download the full video with sound](docs/video/unseen-video.mp4?raw=true)** (1:27, 9 MB, Egyptian Arabic with subtitles)

<sub>The picture above is a short silent preview. All data in it is a fictional company, and it shows the site before the December 2026 redesign.</sub>

</div>

## What it does

| | Feature | Sources |
|---|---|---|
| 1 | **Attack surface map**: subdomains, DNS, exposed services | Certificate transparency (crt.sh), DNS, Shodan InternetDB / API, Censys, VirusTotal |
| 2 | **Email exposure**: SPF / DMARC, known breaches, infostealer infections (counts only) | DNS, XposedOrNot, Hudson Rock |
| 3 | **Vulnerability exposure**: CVEs on exposed services, exploited-in-the-wild flag | NVD (CVSS), CISA KEV, FIRST EPSS, Shodan CVEDB |
| 4 | **Documents and dorks**: archived sensitive files (URLs only, never opened) | Wayback CDX, theHarvester, exiftool, manual dork links |
| 5 | **Dark web exposure**: leak-site claims and index mentions (no page visits) | ransomware.live, Ahmia |
| 6 | **Risk score and evidence**: 0 to 100 score, SHA-256 query log, scan diff, report | Built in |

## Screens

All screens show `unseen.test`, a synthetic lab domain.

| Home page | Results in easy words |
|---|---|
| ![Home page](docs/screenshots/landing.jpg) | ![Results](docs/screenshots/results.jpg) |

| Technical details: every finding with its score and source | Scope Gate: a domain with no permission is blocked |
|---|---|
| ![Technical details](docs/screenshots/technical.jpg) | ![Scope Gate](docs/screenshots/scope-gate.jpg) |

| Report with a fix list | Email check |
|---|---|
| ![Report](docs/screenshots/report.jpg) | ![Email check](docs/screenshots/email.jpg) |

<div align="center"><img src="docs/screenshots/mobile.jpg" width="240" alt="Results on a phone"></div>

## How a scan works

```mermaid
flowchart LR
    A[Domain or email] --> B{Scope Gate}
    B -- not allowed --> X[Blocked + logged]
    B -- passive --> C[Collect from public sources]
    B -- active, with permission only --> D[Nmap / TLS / WAF / Nuclei checks]
    C --> E[Redact personal data]
    D --> F[Correlate passive vs active]
    E --> F
    F --> G[Score + how to fix]
    G --> H[Report + evidence ZIP with SHA-256]
```

- **Passive by default.** Third-party sources only; no scan traffic goes to the target.
- **Active only with permission.** Port, TLS and protection checks are closed until the user proves the domain is
  theirs (DNS TXT record or a `.well-known` file) and the admin approves it. Outside that, active checks run only on
  the isolated lab target, or on sites whose published policy allows them, by the admin and at a limited rate.
- **Email check.** Any email shows only how many known breaches it is in. Details are for its proven owner only.

## Backend

A FastAPI service in Python with SQLite. The React app talks to it over a JSON API, and every scan runs in a
background thread. Start with these files:

| Part | Files | What it does |
|---|---|---|
| Scope Gate | [`scope.py`](backend/app/scope.py), [`ownership.py`](backend/app/ownership.py), [`access_requests.py`](backend/app/access_requests.py) | Decides if a domain may be scanned, how, and by whom. Logs every decision. Checks domain ownership live on three public DNS resolvers (two must agree) or with a file on the domain |
| Collectors | [`sources/`](backend/app/sources) | One module per area, 15 sources plus DNS and RDAP. A source that fails is retried, then reported as a gap, never as a clean result |
| Active checks | [`lab.py`](backend/app/sources/lab.py), [`tls_http.py`](backend/app/sources/tls_http.py), [`waf_check.py`](backend/app/sources/waf_check.py) | Runs Nmap, Nuclei, TLS, header and WAF checks. They do not change data on the target, and have a rate limit outside the lab |
| Evidence | [`evidence.py`](backend/app/evidence.py), [`redact.py`](backend/app/redact.py) | Redacts personal data before storage and writes every outside call of a scan to a query log with SHA-256 |
| Risk | [`risk.py`](backend/app/risk.py), [`correlate.py`](backend/app/correlate.py), [`diff.py`](backend/app/diff.py) | Scores findings, compares public data with our own checks, and compares a scan with the one before it |
| Accounts | [`auth.py`](backend/app/auth.py), [`google_auth.py`](backend/app/google_auth.py) | Google OAuth 2.0 code flow or passwords (PBKDF2), sessions, roles and rate limits |
| Report | [`report.py`](backend/app/report.py), [`remediation.py`](backend/app/remediation.py), [`plain.py`](backend/app/plain.py) | Easy words for each finding, HTML report and evidence ZIP with a hash list, with fix steps for each finding |
| API | [`main.py`](backend/app/main.py) | Routes, access checks, security headers |

### Scoring

Each finding = severity × impact × confidence. CVE severity comes from the NVD CVSS score, and goes to the maximum when
CISA lists the CVE as exploited. For the overall score, each kind of problem counts once, by its worst finding, so
hundreds of subdomains do not count as hundreds of problems. Only a confirmed problem gives points: normal facts,
unconfirmed leads and sources with no answer are listed but add nothing. If a main source does not answer, the scan is marked
**Incomplete** and the source is named. The weights are our own choice.

### Security

- **Access:** every route that returns user data checks the user on the server. A user sees only their own scans, and even the admin cannot
  open another person's email check.
- **Sessions:** random token in an HttpOnly, SameSite cookie. The database keeps only its SHA-256.
- **CSRF and headers:** state-changing calls need a custom header. CSP, `X-Frame-Options` and `nosniff` are on every reply.
- **Injection:** SQL uses parameters, tools run with argument lists and no shell, and domain names are validated first.
- **Untrusted files:** type and size limits, and the metadata tool runs with a memory and time limit.
- **Keys:** read from the environment only, masked in the query log, and never sent to the browser.

### Tests

`backend/tests` has 45 tests. They run offline on synthetic data and cover the scope rules, privacy between users, sign-in,
rate limits, redaction, failed sources and scoring.

```bash
cd backend && python -m pytest -q
```

## Ethics

- The Scope Gate runs before every domain scan and logs each decision (allowed or blocked).
- Personal data (emails, phones, names) is redacted **before** storage.
- No leaked files are downloaded, no onion pages are visited, no credentials are shown: counts and metadata only.
- Every outside call of a scan is logged with UTC time and URL, so results can be checked and repeated.

## Run it on your computer

For viewing and review (see [COPYRIGHT](COPYRIGHT)). No API key is needed: every keyed source is optional.

With Docker (includes Nmap, Nuclei, exiftool and the isolated lab target):

```bash
docker compose up --build        # http://localhost:8000
```

With Python 3.12+ and Node 22+:

```bash
cd frontend && npm ci && npm run build && cd ../backend
python -m venv .venv && . .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8000         # http://localhost:8000
```

The first account you create is the admin. Scan `unseen.test` to see a full result: it is a synthetic domain and works
offline. For real sources with a key, copy `.env.example` to `.env`.

## Tech stack

React (Vite) · Python FastAPI · SQLite · httpx · dnspython · Nmap · Nuclei · Docker · Nginx

## What is in this repository

```
backend/           FastAPI app, collectors, scoring, reports and tests
frontend/          React app (home page, results, requests, scope, settings)
lab/               Synthetic website used as the scan target
docs/              Video and screens (synthetic lab data)
Dockerfile, docker-compose.yml
```

API keys, user data and the setup of the live server are not here.

## Status

Live beta. Started as a university team project and is growing into a hosted platform.

## Thanks

Thank you to **Govany Yohnis**, **Mohamed Ali Ramadan** and **Youssef Tamer**, who shared the cost of the server and
helped with the project.

---

Copyright (c) 2026 UNSEEN. All rights reserved.
No permission is granted to copy, modify, distribute or use this code or its design without written permission.
