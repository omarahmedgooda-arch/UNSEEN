"""Admin view: every source the scan uses, its limit, our own usage, and whether it works right now.

A full scan needs every source, so the admin can see at a glance which one is down or out of quota.
- Keyed sources (Shodan, VirusTotal, Hunter.io): the REAL remaining quota is read from the provider.
- Other sources: the documented limit + how many calls WE made (from the query log).
- "Check now" makes one small call per source. Key values are never returned or logged.
"""
import os
from concurrent.futures import ThreadPoolExecutor
import time

import httpx

from . import config, db

# name in the query log, .env variable (or None), documented limit, small test call
SOURCES = [
    ("Shodan API", "SHODAN_API_KEY", "Query credits per month, set by your Shodan plan", None),
    ("Shodan InternetDB", None, "Free, no key, fair use", "https://internetdb.shodan.io/8.8.8.8"),
    ("Shodan CVEDB", None, "Free, no key, fair use", "https://cvedb.shodan.io/cve/CVE-2021-44228"),
    ("Censys", "CENSYS_API_TOKEN", "Credits set by your Censys plan (see your Censys account)", None),
    ("VirusTotal", "VIRUSTOTAL_API_KEY", "Free key: 4 requests/min, 500/day", None),
    ("Hunter.io", "HUNTER_API_KEY", "Free plan: small monthly search quota", None),
    ("crt.sh", None, "Free, no key, no published limit (often slow)", "https://crt.sh/?q=example.com&output=json"),
    ("NVD (NIST)", "NVD_API_KEY", "5 requests / 30 s without key, 50 / 30 s with key",
     "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228"),
    ("CISA KEV", None, "Free JSON feed", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    ("FIRST EPSS", None, "Free, no key", "https://api.first.org/data/v1/epss?cve=CVE-2021-44228"),
    ("XposedOrNot", None, "Free, no key, rate-limited", "https://api.xposedornot.com/v1/check-email/test@example.com"),
    ("Hudson Rock (Cavalier)", None, "Free OSINT API, rate-limited",
     "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=example.com"),
    ("Wayback CDX", None, "Free, no key, rate-limited", "https://web.archive.org/cdx/search/cdx?url=example.com&limit=1"),
    ("ransomware.live", None, "Free, no key, rate-limited", "https://api.ransomware.live/v2/searchvictims/example"),
    ("Ahmia", None, "Free, no key", "https://ahmia.fi/"),
]


def _has(var: str) -> bool:
    return bool(getattr(config, var, "") or os.getenv(var, ""))


def _err(r: httpx.Response) -> str:
    if r.status_code in (401, 403):
        return f"HTTP {r.status_code}: key rejected or no API access"
    if r.status_code == 429:
        return "HTTP 429: rate limit or quota used up"
    return f"HTTP {r.status_code}"


def _quota(c: httpx.Client, name: str):
    """Real quota from the provider for keyed sources. Returns (ok, text)."""
    if name == "Shodan API":
        r = c.get("https://api.shodan.io/api-info", params={"key": config.SHODAN_API_KEY})
        if r.status_code != 200:
            return False, _err(r)
        j = r.json()
        lim = (j.get("usage_limits") or {}).get("query_credits")
        return True, f"plan {j.get('plan')}: {j.get('query_credits')} query credits left" + (f" of {lim}" if lim else "")
    if name == "VirusTotal":
        key = config.VIRUSTOTAL_API_KEY
        r = c.get(f"https://www.virustotal.com/api/v3/users/{key}/overall_quotas", headers={"x-apikey": key})
        if r.status_code != 200:
            return False, _err(r)
        d = (r.json().get("data") or {}).get("api_requests_daily", {}).get("user", {})
        return True, f"today {d.get('used')}/{d.get('allowed')} requests"
    if name == "Hunter.io":
        r = c.get("https://api.hunter.io/v2/account", params={"api_key": config.HUNTER_API_KEY})
        if r.status_code != 200:
            return False, _err(r)
        d = r.json().get("data", {})
        s = (d.get("requests") or {}).get("searches") or {}
        return True, f"plan {d.get('plan_name')}: searches {s.get('used')}/{s.get('available')} this month"
    if name == "Censys":
        r = c.get("https://api.platform.censys.io/v3/global/asset/host/8.8.8.8",
                  headers={"Authorization": f"Bearer {config.CENSYS_API_TOKEN}",
                           "Accept": "application/vnd.censys.api.v3.host.v1+json"})
        return (True, "works (credits are shown in your Censys account)") if r.status_code == 200 else (False, _err(r))
    return None


def _ping(c: httpx.Client, url: str):
    t = time.time()
    r = c.get(url)
    ms = int((time.time() - t) * 1000)
    return (r.status_code < 400, f"HTTP {r.status_code} in {ms} ms") if r.status_code != 429 else (False, _err(r))


def _check(client: httpx.Client, name: str, var, url):
    """One small live call. Returns (status, detail)."""
    try:
        if var and name != "NVD (NIST)":
            if not _has(var):
                return "missing", f"{var} is empty in .env: the keyless fallback is used"
            ok, txt = _quota(client, name)
        else:
            ok, txt = _ping(client, url)
    except Exception as e:          # network, DNS, TLS, timeout
        ok, txt = False, f"could not reach it ({type(e).__name__})"
    return ("ok" if ok else "error"), txt


def report(check: bool = False) -> list[dict]:
    today = time.strftime("%Y-%m-%d", time.gmtime())
    month = time.strftime("%Y-%m", time.gmtime())
    out = []
    for name, var, limit, url in SOURCES:
        used = db.one("SELECT SUM(ts LIKE ?) AS day, SUM(ts LIKE ?) AS mon FROM queries "
                      "WHERE source=? AND status NOT LIKE '%fixture%'", (today + "%", month + "%", name)) or {}
        last = db.one("SELECT ts, status FROM queries WHERE source=? AND status NOT LIKE '%fixture%' "
                      "ORDER BY id DESC LIMIT 1", (name,))
        out.append({"source": name, "limit": limit, "used_today": used.get("day") or 0,
                    "used_month": used.get("mon") or 0,
                    "last": f"{last['status']} at {last['ts']}" if last else "not used yet",
                    "key": None if var is None else ("set" if _has(var) else "not set"),
                    "status": "unknown", "detail": ""})
    if check:                       # all sources at the same time, so the button answers in seconds
        with httpx.Client(timeout=20, headers={"User-Agent": config.USER_AGENT}) as client, \
                ThreadPoolExecutor(max_workers=8) as pool:
            results = pool.map(lambda s: _check(client, s[0], s[1], s[3]), SOURCES)
            for row, (st, txt) in zip(out, results):
                row["status"], row["detail"] = st, txt
    return out
