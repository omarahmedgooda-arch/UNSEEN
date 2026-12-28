"""Feature 1 - Attack Surface Map: crt.sh (certificate transparency), DNS, Shodan InternetDB.
OSINT sources. No traffic is sent to the target's servers."""
import json
import re

import dns.resolver

from ..config import CENSYS_API_TOKEN, SHODAN_API_KEY, VIRUSTOTAL_API_KEY

FEATURE = "attack_surface"
# Whole words only ("feedback" must not match "db"). "mail" and "api" are not here: every company has them on purpose.
INTERESTING = {"dev", "develop", "development", "test", "testing", "stag", "stage", "staging", "uat", "qa", "admin", "vpn",
               "jenkins", "git", "gitlab", "backup", "old", "beta", "internal", "intranet", "portal", "remote", "ftp", "db",
               "sql", "owa", "sso"}
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
               6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 5900: "VNC", 11211: "Memcached",
               1433: "MSSQL", 2375: "Docker API", 5601: "Kibana", 8080: "HTTP-alt/admin"}
CDN_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}  # opened by the CDN, not the org
PROVIDERS = {"google": "Google Workspace", "outlook": "Microsoft 365", "protection.outlook": "Microsoft 365",
             "cloudflare": "Cloudflare", "awsdns": "Amazon Route 53", "azure": "Microsoft Azure",
             "zoho": "Zoho Mail", "mimecast": "Mimecast", "proofpoint": "Proofpoint",
             "domaincontrol": "GoDaddy DNS", "registrar-servers": "Namecheap DNS"}
RESOLVER_IPS = ["1.1.1.1", "8.8.8.8"]
MAX_HOSTS = 25


def is_interesting(host: str) -> bool:
    """dev, old-admin, test2... : a name that sounds like a test, admin or remote access site."""
    return bool(INTERESTING & set(re.split(r"[^a-z]+", host.split(".")[0])))


def dns_lookup(ctx, name, rtype):
    """Resolve one record through a PUBLIC resolver and log it as a query.
    [] = the record does not exist. None = DNS did not answer, so we know nothing."""
    url = f"dns://{RESOLVER_IPS[0]}/{name}?type={rtype}"
    if ctx.mock:
        data = ctx.fixtures_dns().get(name, {}).get(rtype, [])
        ctx.log_query("dns", "DNS", url, "fixture",
                      json.dumps(data), "Synthetic fixture for lab mock domain")
        return data
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = RESOLVER_IPS
    r.lifetime = 8
    try:
        ans = r.resolve(name, rtype)
        out = [a.to_text().strip('"') if rtype != "TXT" else
               "".join(s.decode(errors="ignore") for s in a.strings) for a in ans]
        ctx.log_query("dns", "DNS", url, "NOERROR", json.dumps(out))
        return out
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        ctx.log_query("dns", "DNS", url, "NXDOMAIN/NoAnswer", "[]")
        return []
    except Exception as e:  # timeout, no network...
        ctx.log_query("dns", "DNS", url, "error", "", f"{type(e).__name__}: {e}")
        return None


def _vcard_fn(entity):
    """The 'fn' (formatted name) from an RDAP entity's vCard. For the registrar this is the
    company name (an organisation, not a person), so it is safe to keep."""
    try:
        for field in entity["vcardArray"][1]:
            if field[0] == "fn":
                return field[3]
    except (KeyError, IndexError, TypeError):
        pass
    return None


def registration(ctx):
    """WHOIS via RDAP - JSON over HTTPS. RDAP asks the domain's REGISTRY (rdap.org routes to the
    right one), not the target's own servers, so it stays passive. We keep only non-personal
    fields: registrar, key dates, name servers and status. The raw reply is redacted in the query
    log, and registrant name / email / phone / address (TC-03) are never extracted or stored.
    Returns None when the TLD publishes no RDAP (e.g. some ccTLDs): 'no public record', not an error."""
    data, qid = ctx.fetch(FEATURE, "RDAP (WHOIS)", f"https://rdap.org/domain/{ctx.domain}",
                          fixture_key="rdap")
    if not isinstance(data, dict) or not data:
        return None
    reg = {"registrar": None, "created": None, "updated": None, "expires": None,
           "nameservers": [], "status": []}
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            reg["registrar"] = _vcard_fn(ent)
            break
    events = {"registration": "created", "last changed": "updated", "expiration": "expires"}
    for ev in data.get("events") or []:
        key = events.get((ev.get("eventAction") or "").lower())
        if key and ev.get("eventDate"):
            reg[key] = str(ev["eventDate"])[:10]
    reg["nameservers"] = sorted({(ns.get("ldhName") or "").lower()
                                 for ns in (data.get("nameservers") or []) if ns.get("ldhName")})
    reg["status"] = list(data.get("status") or [])
    # TC-03: a raw RDAP reply can carry registrant name / address / phone that our text redaction
    # does not reliably catch, so replace the stored query body with ONLY the non-personal fields
    # we keep. sha256_raw (the integrity hash of what we received) is left untouched.
    if qid:
        from .. import db
        from ..evidence import sha256
        clean = json.dumps(reg)
        db.execute("UPDATE queries SET body=?, sha256_stored=?, redactions=?, note=? WHERE id=?",
                   (clean, sha256(clean), 0,
                    "stored only non-personal registration fields (TC-03)", qid))
    return reg if (reg["registrar"] or reg["created"] or reg["nameservers"]) else None


def subdomain_findings(ctx, subs, online, qid):
    """A test/admin name is a problem only if it has a public address today. Old certificates keep dead names for years."""
    for s in subs:
        named = is_interesting(s)
        hot = named and s in online
        ctx.add_finding(
            FEATURE, f"Subdomain: {s}",
            "Found in public certificate transparency logs." + (
                " It has a public address and the name suggests a non-production or admin service." if hot else
                " The name suggests a test or admin service, but we found no public address for it now." if named else ""),
            severity=2 if hot else 1, impact=3 if hot else 2, confidence="high", source="crt.sh",
            evidence_url=f"https://crt.sh/?q={s}", query_id=qid,
            recommendation=("Confirm the service is needed; restrict non-production/admin hosts behind "
                            "VPN or SSO." if hot else "Keep in asset inventory and monitor."),
            key=f"{FEATURE}:sub:{s}", category="subdomain_nonprod" if hot else "subdomain",
            why=("Name looks like dev/admin/remote access and it is online: severity 2, impact 3" if hot else
                 "Public hostname in CT logs: a normal fact, no points"))


def run(ctx) -> dict:
    domain = ctx.domain
    result = {"subdomains": [], "hosts": {}, "dns": {}}

    # 1) Certificate transparency (crt.sh) -> subdomains
    data, qid = ctx.fetch(FEATURE, "crt.sh", "https://crt.sh/", fixture_key="crtsh",
                          params={"q": f"%.{domain}", "output": "json"})
    subs = set()
    for row in data or []:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n.endswith("." + domain):
                subs.add(n)
    # 1b) VirusTotal passive DNS subdomains (optional key)
    if VIRUSTOTAL_API_KEY and not ctx.mock:
        vt, _ = ctx.fetch(FEATURE, "VirusTotal", f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                          params={"limit": "40"}, headers={"x-apikey": VIRUSTOTAL_API_KEY})
        for item in (vt or {}).get("data", []) if isinstance(vt, dict) else []:
            n = str(item.get("id", "")).lower()
            if n.endswith("." + domain):
                subs.add(n)
    subs.discard("")
    subs.discard(domain)
    subs.discard("www." + domain)
    result["subdomains"] = sorted(subs)
    if data is None:
        ctx.add_finding(FEATURE, "Source unavailable: crt.sh", "crt.sh did not answer; coverage gap.",
                        1, 1, "low", "crt.sh", query_id=qid,
                        recommendation="Re-run later; note the gap in the limitations section.",
                        key=f"{FEATURE}:unavailable:crtsh", category="gap")
    elif not subs:
        ctx.no_evidence(FEATURE, "subdomains / certificates", "crt.sh", qid)
    # 2) DNS records of the apex domain
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        result["dns"][rtype] = dns_lookup(ctx, domain, rtype) or []
    if not any(result["dns"].values()):
        ctx.no_evidence(FEATURE, "DNS records", "public DNS resolver")

    # 2b) Domain registration (WHOIS via RDAP). Shown as information only, never a scored finding.
    result["registration"] = registration(ctx)

    # Third-party dependencies from MX / NS
    for rtype in ("MX", "NS"):
        for rec in result["dns"].get(rtype, []):
            for k, name in PROVIDERS.items():
                if k in rec.lower():
                    ctx.add_finding(FEATURE, f"Third-party dependency: {name} ({rtype})",
                                    f"{rtype} record {rec} shows reliance on {name}.", 1, 3, "high", "DNS",
                                    recommendation="Track the provider in the supplier register; enable MFA "
                                                   "and audit logs at the provider.",
                                    key=f"{FEATURE}:3p:{name}:{rtype}", category="third_party",
                                    why="Supplier dependency: low severity, impact 3 if the provider is breached")
                    break

    # 3) Resolve hosts -> IPs, then Shodan InternetDB (passive, pre-collected data)
    # Names that sound like test/admin sites go first, so the MAX_HOSTS limit never skips them for a normal name.
    ips, online = {}, set()
    for host in [domain] + sorted(result["subdomains"], key=lambda h: (not is_interesting(h), h))[:MAX_HOSTS]:
        for ip in (result["dns"]["A"] if host == domain else dns_lookup(ctx, host, "A") or []):
            ips.setdefault(ip, set()).add(host)
            online.add(host)
    subdomain_findings(ctx, result["subdomains"], online, qid if data else None)
    for n, (ip, hosts) in enumerate(ips.items()):
        info, qid = shodan_host(ctx, ip)
        if n < 10:
            censys_host(ctx, ip, hosts)
        if not info or not isinstance(info, dict):
            continue
        info["hosts"] = sorted(hosts)
        result["hosts"][ip] = info
        cdn = "cdn" in (info.get("tags") or [])
        for port in info.get("ports", []):
            name = None if cdn and port in CDN_PORTS else RISKY_PORTS.get(port)
            ctx.add_finding(
                FEATURE, f"Exposed service {ip}:{port}" + (f" ({name})" if name else " (CDN edge)" if cdn else ""),
                f"Hosts: {', '.join(sorted(hosts))}. Indexed by Shodan InternetDB (no scan by UNSEEN)."
                + (" The IP is a shared CDN edge: this port is opened by the CDN for all its customers." if cdn else ""),
                severity=4 if name else 1, impact=4 if name else 2, confidence="medium",
                source=info.get("_source", "Shodan InternetDB"), evidence_url=f"https://www.shodan.io/host/{ip}",
                query_id=qid,
                recommendation=(f"Close {name} to the internet or restrict by firewall/VPN." if name
                                else "Expected web service; keep patched."),
                key=f"{FEATURE}:port:{ip}:{port}", category="exposed_risky_port" if name else "exposed_web",
                why=("Database/remote-admin port open to the internet: severity 4, impact 4" if name else
                     "Normal web/mail service: severity 1, impact 2"))
    return result


def shodan_host(ctx, ip):
    """Full Shodan API if a key is set (more detail), otherwise the free keyless InternetDB."""
    if SHODAN_API_KEY and not ctx.mock:
        info, qid = ctx.fetch(FEATURE, "Shodan API", f"https://api.shodan.io/shodan/host/{ip}",
                              params={"key": SHODAN_API_KEY})
        if isinstance(info, dict) and info.get("ports"):
            vulns = info.get("vulns") or []
            return {"ports": sorted(set(info["ports"])), "vulns": sorted(vulns),
                    "cpes": [c for d in info.get("data", []) for c in d.get("cpe23", d.get("cpe", []))],
                    "hostnames": info.get("hostnames", []), "tags": info.get("tags", []), "_source": "Shodan API"}, qid
    info, qid = ctx.fetch(FEATURE, "Shodan InternetDB", f"https://internetdb.shodan.io/{ip}",
                          fixture_key=f"internetdb:{ip}")
    return info, qid


def censys_host(ctx, ip, hosts):
    """Censys Platform host view (optional token): adds services that Shodan did not index."""
    if not CENSYS_API_TOKEN or ctx.mock:
        return
    data, qid = ctx.fetch(FEATURE, "Censys", f"https://api.platform.censys.io/v3/global/asset/host/{ip}",
                          headers={"Authorization": f"Bearer {CENSYS_API_TOKEN}",
                                   "Accept": "application/vnd.censys.api.v3.host.v1+json"})
    if not isinstance(data, dict):
        return
    res = data.get("result", data)
    res = res.get("resource", res) if isinstance(res, dict) else {}
    for svc in res.get("services", []) or []:
        port = svc.get("port")
        if not port:
            continue
        name = RISKY_PORTS.get(port)
        proto = svc.get("protocol") or svc.get("service_name") or ""
        ctx.add_finding(
            FEATURE, f"Exposed service {ip}:{port}" + (f" ({name})" if name else ""),
            f"Hosts: {', '.join(sorted(hosts))}. Protocol {proto}. Indexed by Censys (no scan by UNSEEN).",
            severity=4 if name else 1, impact=4 if name else 2, confidence="medium", source="Censys",
            evidence_url=f"https://platform.censys.io/hosts/{ip}", query_id=qid,
            recommendation=(f"Close {name} to the internet or restrict by firewall/VPN." if name
                            else "Expected web service; keep patched."),
            key=f"{FEATURE}:port:{ip}:{port}", category="exposed_risky_port" if name else "exposed_web",
                why=("Database/remote-admin port open to the internet: severity 4, impact 4" if name else
                     "Normal web/mail service: severity 1, impact 2"))
