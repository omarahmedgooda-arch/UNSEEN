"""One live test call per API key, so the admin can see in one click that every key works.

Each test hits a cheap endpoint of the provider. The key value is never returned or logged:
only ok / error message / small info (plan, credits) goes back to the browser.
"""
import httpx

from . import config


def _err(r: httpx.Response) -> str:
    if r.status_code in (401, 403):
        return f"HTTP {r.status_code}: key rejected (wrong or expired key, or plan has no API access)"
    if r.status_code == 429:
        return "HTTP 429: rate limit or quota used up"
    return f"HTTP {r.status_code}"


def _shodan(c):
    r = c.get("https://api.shodan.io/api-info", params={"key": config.SHODAN_API_KEY})
    if r.status_code != 200:
        return False, _err(r)
    j = r.json()
    return True, f"plan {j.get('plan')}, query credits {j.get('query_credits')}"


def _censys(c):
    r = c.get("https://api.platform.censys.io/v3/global/asset/host/8.8.8.8",
              headers={"Authorization": f"Bearer {config.CENSYS_API_TOKEN}",
                       "Accept": "application/vnd.censys.api.v3.host.v1+json"})
    return (True, "host lookup works") if r.status_code == 200 else (False, _err(r))


def _virustotal(c):
    r = c.get("https://www.virustotal.com/api/v3/domains/example.com",
              headers={"x-apikey": config.VIRUSTOTAL_API_KEY})
    return (True, "domain lookup works") if r.status_code == 200 else (False, _err(r))


def _hunter(c):
    r = c.get("https://api.hunter.io/v2/account", params={"api_key": config.HUNTER_API_KEY})
    if r.status_code != 200:
        return False, _err(r)
    d = r.json().get("data", {})
    searches = (d.get("requests") or {}).get("searches") or {}
    return True, f"plan {d.get('plan_name')}, searches used {searches.get('used')}/{searches.get('available')}"


TESTS = [("Shodan", "SHODAN_API_KEY", _shodan), ("Censys", "CENSYS_API_TOKEN", _censys),
         ("VirusTotal", "VIRUSTOTAL_API_KEY", _virustotal), ("Hunter.io", "HUNTER_API_KEY", _hunter)]


def run() -> list[dict]:
    out = []
    with httpx.Client(timeout=15, headers={"User-Agent": config.USER_AGENT}) as c:
        for name, var, fn in TESTS:
            if not getattr(config, var):
                out.append({"source": name, "variable": var, "status": "missing",
                            "detail": f"{var} is empty in .env - the keyless fallback is used"})
                continue
            try:
                ok, detail = fn(c)
            except Exception as e:          # network error, DNS, TLS...
                ok, detail = False, f"could not reach the API ({type(e).__name__})"
            out.append({"source": name, "variable": var, "status": "ok" if ok else "error", "detail": detail})
    return out
