<div align="center">

# UNSEEN

**See what attackers see, before they do.**

External attack surface and OSINT exposure platform. It maps a domain's public footprint,
checks if an email was in a known breach, scores the risk, and gives a fix list with evidence you can verify.

**[Open the live site](https://unseenscan.duckdns.org)** · [Screens](#screens) · [How it works](#how-a-scan-works)

<a href="docs/video/unseen-video.mp4?raw=true"><img src="docs/video/preview.webp" width="820" alt="UNSEEN video, silent preview"></a>

**[Download the full video with sound](docs/video/unseen-video.mp4?raw=true)** (1:27, 9 MB, Egyptian Arabic with subtitles)

<sub>The picture above is a short silent preview. All data in it is a fictional company.</sub>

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

| Landing page | Results and risk score |
|---|---|
| ![Landing page](docs/screenshots/landing.png) | ![Results](docs/screenshots/results.png) |

| Report with a fix list | Scope Gate: a domain with no permission is blocked |
|---|---|
| ![Report](docs/screenshots/report.png) | ![Scope Gate](docs/screenshots/scope-gate.png) |

| Email check | Mobile |
|---|---|
| ![Email check](docs/screenshots/domain-email.png) | <img src="docs/screenshots/mobile.png" width="220" alt="Mobile"> |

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

## How the score works

Each finding = severity × impact × confidence. For the overall score, each kind of problem counts once, by its worst
finding, so hundreds of subdomains do not count as hundreds of problems. If a main source does not answer, the scan is
marked **Incomplete** and the source is named. The weights are our own choice.

## Ethics and security

- The Scope Gate runs before every scan and logs each decision (allowed or blocked).
- Personal data (emails, phones, names) is redacted **before** storage.
- No leaked files are downloaded, no onion pages are visited, no credentials are shown: counts and metadata only.
- Every outside call is logged with UTC time, URL and SHA-256 of the raw answer, so results can be checked and repeated.
- Google sign-in, HttpOnly cookies, CSRF header, rate limits and per-user scan quotas.

## Tech stack

React (Vite) · Python FastAPI · SQLite · httpx · dnspython · Nmap · Nuclei · Docker · Nginx

## What is in this repository

This public repository is a **showcase**. The backend, collectors and scoring engine are in a private repository.

```
docs/video/        The project video and its preview
docs/screenshots/  Screens of the running platform (synthetic lab data)
frontend/          React UI (landing page, scans, requests, scope, settings)
```

## Status

Live beta. Built as a university security project and growing into a hosted platform.

---

Copyright (c) 2026 UNSEEN. All rights reserved.
No permission is granted to copy, modify, distribute or use this code or its design without written permission.
