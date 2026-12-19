<div align="center">

# UNSEEN

**See what attackers see, before they do.**

External attack surface & OSINT exposure platform: map a domain's public footprint,
check if an email was exposed, score the risk, and get a fix list with evidence you can verify.

![Landing page](docs/screenshots/landing.png)

</div>

---

## What it does

| | Feature | Sources |
|---|---|---|
| 1 | **Attack surface map**: subdomains, DNS, exposed services | Certificate transparency (crt.sh), DNS, Shodan InternetDB / API, Censys, VirusTotal |
| 2 | **Email exposure**: SPF / DMARC, breaches, info-stealer infections (counts only) | DNS, XposedOrNot, Hudson Rock |
| 3 | **Vulnerability exposure**: CVEs on exposed services, exploited-in-the-wild flag | NVD (CVSS), CISA KEV, FIRST EPSS, Shodan CVEDB |
| 4 | **Documents & dorks**: archived sensitive files (URLs only, never opened) | Wayback CDX, theHarvester, exiftool, manual dork links |
| 5 | **Dark web exposure**: leak-site claims and index mentions (no page visits) | ransomware.live, Ahmia |
| 6 | **Risk score & evidence**: severity × impact × confidence, SHA-256 query log, scan diff, PDF-ready report | Built in |

## Screens

| Domain or email | Results and risk score |
|---|---|
| ![Domain or email](docs/screenshots/domain-email.png) | ![Results](docs/screenshots/results.png) |

| Passive vs active correlation | Admin: API limits and health |
|---|---|
| ![Active checks](docs/screenshots/active-checks.png) | ![API health](docs/screenshots/api-health.png) |

<p align="center"><img src="docs/screenshots/mobile.png" width="260" alt="Mobile"></p>

## How a scan works

```mermaid
flowchart LR
    A[Domain or email] --> B{Scope Gate}
    B -- not allowed --> X[Blocked + logged]
    B -- passive --> C[Collect from public sources]
    B -- active, verified owner only --> D[Nmap / TLS / WAF checks]
    C --> E[Redact personal data]
    D --> F[Correlate passive vs active]
    E --> F
    F --> G[Score + fix playbook]
    G --> H[Report + evidence ZIP with SHA-256]
```

- **Passive by default.** Third-party sources only; nothing is sent to the target.
- **Active only with proof.** Port, TLS and protection checks unlock only for a domain the user has verified
  (DNS TXT record or `.well-known` file), an approved engagement, or the isolated lab target.
- **Email mode is lookup-only.** Only the user's own email, or one on a domain they are authorised for.

## Ethics & security built in

- Scope Gate runs before every query and logs each decision (allowed / blocked).
- Personal data (emails, phones, names) is redacted **before** storage.
- No leaked files are downloaded, no onion pages are visited, no credentials are shown: counts and metadata only.
- Every outside call is logged with UTC time, URL and SHA-256 of the raw answer, so results can be checked and repeated.
- Google sign-in, HttpOnly cookies, CSRF header, rate limits and per-user scan quotas.

## Tech stack

React (Vite) · Python FastAPI · SQLite · httpx · dnspython · Nmap · Docker

## Repository

This public repository is a **showcase**: README, screenshots and the React frontend.
The backend, collectors and scoring engine are kept in a private repository.

```
frontend/          React UI (landing page, scans, scope, settings)
docs/screenshots/  Screens of the running platform (synthetic lab data)
```

## Status

Beta. Built as a university security project and growing into a hosted platform.

---

Copyright (c) 2026 UNSEEN. All rights reserved.
No permission is granted to copy, modify, distribute or use this code or its design without written permission.
