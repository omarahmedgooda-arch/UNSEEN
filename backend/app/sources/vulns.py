"""Feature 3 - Vulnerability Exposure.

Where the CVE information comes from (all public, official sources):
  * CVE list per host ....... Shodan InternetDB / Shodan API (CVEs inferred from service banners)
  * CVSS v3 score + vector .. NVD - NIST National Vulnerability Database (API 2.0)
  * Exploited in the wild ... CISA KEV - Known Exploited Vulnerabilities catalogue
  * Exploit probability ..... FIRST EPSS - Exploit Prediction Scoring System (30-day probability)
  * Quick summary/fallback .. Shodan CVEDB (used if NVD does not answer)
Severity rule: see risk.cve_severity()."""
import json
import os
import time

from .. import risk
from ..config import DATA_DIR

FEATURE = "vulns"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE = DATA_DIR / "kev_cache.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
MAX_CVES = 15


def load_kev(ctx) -> dict:
    if not ctx.mock and KEV_CACHE.exists() and time.time() - KEV_CACHE.stat().st_mtime < 86400:
        data = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
        ctx.log_query(FEATURE, "CISA KEV", KEV_URL, "cache", "", "Local copy < 24h old")
    else:
        data, _ = ctx.fetch(FEATURE, "CISA KEV", KEV_URL, fixture_key="kev")
        if data and not ctx.mock:
            KEV_CACHE.write_text(json.dumps(data), encoding="utf-8")
    return {v.get("cveID"): v for v in (data or {}).get("vulnerabilities", [])}


def load_epss(ctx, cves: list[str]) -> dict:
    data, _ = ctx.fetch(FEATURE, "FIRST EPSS", EPSS_URL, fixture_key="epss", params={"cve": ",".join(cves)})
    return {d["cve"]: d for d in (data or {}).get("data", [])} if isinstance(data, dict) else {}


def nvd(ctx, cve: str) -> tuple[dict, int | None]:
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else None
    data, qid = ctx.fetch(FEATURE, "NVD (NIST)", NVD_URL, fixture_key=f"nvd:{cve}", params={"cveId": cve},
                          headers=headers)
    if not ctx.mock:
        time.sleep(0.7 if NVD_API_KEY else 6.2)   # NVD public rate limit: 5 requests / 30 s without a key
    try:
        c = data["vulnerabilities"][0]["cve"]
    except (TypeError, KeyError, IndexError):
        return {}, qid
    metrics = c.get("metrics", {})
    m = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or [{}])[0].get("cvssData", {})
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    refs = [r["url"] for r in c.get("references", []) if set(r.get("tags", [])) & {"Patch", "Vendor Advisory"}]
    return {"cvss": m.get("baseScore"), "vector": m.get("vectorString"), "summary": desc,
            "patch_refs": refs[:3], "cwe": [w["description"][0]["value"] for w in c.get("weaknesses", [])
                                             if w.get("description")][:2]}, qid


def run(ctx, hosts: dict) -> dict:
    cve_hosts = {}
    for ip, info in hosts.items():
        for cve in info.get("vulns", []):
            cve_hosts.setdefault(cve, set()).add(ip)
    if not hosts:
        ctx.add_finding(FEATURE, "Vulnerabilities not assessed (no indexed hosts)",
                        "No IP address had Shodan data, so no CVE lookup was possible.",
                        1, 1, "low", "Shodan InternetDB", key=f"{FEATURE}:not-assessed", category="gap")
        return {"cves": []}
    if not cve_hosts:
        ctx.no_evidence(FEATURE, "CVEs on indexed services", "Shodan InternetDB")
        return {"cves": []}

    kev = load_kev(ctx)
    # Keep KEV (CISA known-exploited) CVEs first so the MAX_CVES cap can never silently drop an
    # actively-exploited one; the rest follow by CVE id for repeatability.
    cves = sorted(cve_hosts, key=lambda c: (c not in kev, c))[:MAX_CVES]
    epss = load_epss(ctx, cves)
    out = []
    for cve in cves:
        n, qid = nvd(ctx, cve)
        if not n.get("cvss"):                                   # fallback: Shodan CVEDB
            data, qid2 = ctx.fetch(FEATURE, "Shodan CVEDB", f"https://cvedb.shodan.io/cve/{cve}",
                                   fixture_key=f"cvedb:{cve}")
            data = data if isinstance(data, dict) else {}
            n = {**n, "cvss": data.get("cvss_v3") or data.get("cvss"), "summary": n.get("summary") or data.get("summary", "")}
            qid = qid or qid2
        k = kev.get(cve)
        e = epss.get(cve, {})
        sev, why = risk.cve_severity(n.get("cvss"), bool(k), e.get("epss"))
        item = {"cve": cve, "cvss": n.get("cvss"), "vector": n.get("vector"), "epss": e.get("epss"),
                "epss_percentile": e.get("percentile"), "kev": bool(k), "hosts": sorted(cve_hosts[cve]),
                "summary": (n.get("summary") or "")[:300], "patch_refs": n.get("patch_refs", []),
                "kev_action": (k or {}).get("requiredAction"), "kev_due": (k or {}).get("dueDate")}
        out.append(item)
        detail = (f"Hosts: {', '.join(item['hosts'])}\nNVD CVSS v3: {item['cvss']} {item['vector'] or ''}\n"
                  f"FIRST EPSS: {item['epss']} (percentile {item['epss_percentile']})\n"
                  f"CISA KEV: {'YES - required action: ' + str(item['kev_action']) + ', due ' + str(item['kev_due']) if k else 'no'}\n"
                  f"{item['summary']}")
        if item["patch_refs"]:
            detail += "\nPatch / advisory: " + " ".join(item["patch_refs"])
        ctx.add_finding(
            FEATURE, f"{cve}{' (CISA KEV - exploited in the wild)' if k else ''}", detail,
            severity=sev, impact=4, confidence="medium", source="Shodan + NVD + CISA KEV + FIRST EPSS",
            evidence_url=f"https://nvd.nist.gov/vuln/detail/{cve}", query_id=qid,
            recommendation=("Patch or isolate now (KEV)." if k else "Verify the version and patch."),
            key=f"{FEATURE}:{cve}", category="cve_kev" if k else "cve",
            why=why + "; impact 4 = internet-facing service; confidence medium = version inferred from banner")
    return {"cves": out}
