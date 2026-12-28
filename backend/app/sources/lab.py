"""Active checks - ONLY on the lab target, an owner-verified domain, or an approved engagement (scope.py).
Lab checks.

Goal: thorough and RELIABLE, never destructive and never evasive.
  1. Nmap  : top 1000 TCP ports, service/version detection, SAFE NSE scripts (TLS, certificate, HTTP headers,
             SSH, FTP anonymous, SMB signing...). Polite rate, retries, host timeout; falls back to a lighter scan
             if the first run fails. Parsed from XML (-oX) so results are exact.
  2. Python: TLS certificate + protocol versions + HTTP security headers + cookie flags (works without Nmap).
  3. Protection check: does the WAF/filtering block 5 classic, harmless attack signatures? (waf_check.py)
  4. Nuclei: CVE / misconfiguration / exposure templates on every web URL Nmap found; DoS, fuzzing,
             intrusive and brute-force templates are excluded; rate-limited.
Each tool is independent: if one fails, the others still run and partial results are kept.
Coverage (what ran, what failed, why) is saved for the report.
"""
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from . import tls_http, waf_check
from ..config import NUCLEI_TEMPLATES

FEATURE = "lab"
NSE_SAFE = ("ssl-enum-ciphers,ssl-cert,http-title,http-headers,http-security-headers,http-server-header,"
            "ssh2-enum-algos,ssh-auth-methods,ftp-anon,smb-security-mode,smb2-security-mode,mysql-info,"
            "rdp-enum-encryption,banner")
RISKY = {"ftp": 4, "telnet": 5, "mysql": 4, "ms-sql-s": 4, "postgresql": 4, "redis": 5, "mongodb": 5,
         "vnc": 4, "microsoft-ds": 4, "netbios-ssn": 3, "ms-wbt-server": 4, "elasticsearch": 4, "memcached": 4,
         "docker": 5, "rpcbind": 3, "snmp": 3}
WEB = {"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http", "ssl/https"}


def _nmap_cmd(exe, target, light=False, rate=None, strict=False):
    if strict:  # bug bounty programme: Nmap's --max-rate covers the port scan but NOT -sV, so versions are not probed
        minutes = math.ceil(200 / rate / 60) + 5          # 100 ports, each tried at most twice
        return [exe, "-sT", "-Pn", "--top-ports", "100", "--max-rate", f"{rate:g}", "--max-parallelism", "1",
                "--max-retries", "1", "--host-timeout", f"{minutes}m", "-oX", "-", target]
    if rate:    # a user's own domain on the public server: light profile, rate-limited
        return [exe, "-sT", "-Pn", "--top-ports", "100", "-sV", "--version-light", "--max-rate", str(rate),
                "--max-parallelism", "2", "--max-retries", "1", "--host-timeout", "10m", "-oX", "-", target]
    if light:   # fallback: fewer ports, no scripts
        return [exe, "-sT", "-Pn", "-T3", "--top-ports", "100", "-sV", "--version-light",
                "--max-retries", "2", "--host-timeout", "10m", "-oX", "-", target]
    return [exe, "-sT", "-Pn", "-T4", "--top-ports", "1000", "-sV", "--max-retries", "2", "--max-rate", "300",
            "--host-timeout", "25m", "--script", NSE_SAFE, "--script-timeout", "60s", "-oX", "-", target]


CONTROL_IP = "192.0.2.1"   # RFC 5737 documentation address: never routed, so no real port can be open there


def _intercepted(ctx, exe, ports):
    """Control check. Some antivirus / ISP proxies answer ports like 21 or 25 themselves, so Nmap sees them
    'open' on every host. We scan the same ports on an address that cannot exist; anything 'open' there is
    answered by our own network, not by the target, and is removed from the result."""
    if not ports:
        return set()
    cmd = [exe, "-sT", "-Pn", "-p", ",".join(str(p["port"]) for p in ports), "--max-retries", "1",
           "--host-timeout", "60s", "-oX", "-", CONTROL_IP]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        _, fake = _parse_nmap(r.stdout)
    except (subprocess.TimeoutExpired, ET.ParseError, OSError):
        return set()
    bad = {p["port"] for p in fake}
    ctx.log_query(FEATURE, "Nmap control", " ".join(cmd[1:]), f"exit {r.returncode}", r.stdout[-20000:],
                  f"Answered locally (ignored): {sorted(bad)}" if bad else "No local interception")
    return bad


def _parse_nmap(xml_text):
    root = ET.fromstring(xml_text)
    host = root.find("host")
    if host is None:
        return None, []
    addr = host.find("address")
    ports = []
    for p in host.iter("port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = p.find("service")
        ports.append({
            "port": int(p.get("portid")), "proto": p.get("protocol"),
            "service": (svc.get("name") if svc is not None else "") or "",
            "tunnel": (svc.get("tunnel") if svc is not None else "") or "",
            "version": " ".join(x for x in [(svc.get(k) if svc is not None else "") for k in ("product", "version", "extrainfo")] if x),
            "scripts": {s.get("id"): s.get("output", "") for s in p.findall("script")},
        })
    return (addr.get("addr") if addr is not None else None), ports


def nmap(ctx):
    exe = shutil.which("nmap")
    if not exe:
        ctx.log_query(FEATURE, "Nmap", "nmap (not found)", "not-installed", "", "Install Nmap to run port checks.")
        ctx.add_finding(FEATURE, "Nmap not installed - port/service check skipped", "", 1, 1, "low", "Nmap",
                        key=f"{FEATURE}:nmap:missing", category="gap")
        return {"target": ctx.target, "ip": None, "ports": [], "ran": False, "status": "not-installed"}
    attempts = []
    rate = max(1, int(round(1 / ctx.delay))) if ctx.light else None
    if ctx.strict:
        rate = 0.95 / ctx.delay                               # a little under the limit; can be below 1 per second
    for light in ((True,) if ctx.light else (False, True)):   # retry once with a lighter profile
        cmd = _nmap_cmd(exe, ctx.target, light, rate, ctx.strict)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
            qid = ctx.log_query(FEATURE, "Nmap", " ".join(cmd[1:]), f"exit {r.returncode}", r.stdout[-200000:])
            ip, ports = _parse_nmap(r.stdout)
            attempts.append("light" if light else "full")
            break
        except (subprocess.TimeoutExpired, ET.ParseError, OSError) as e:
            ctx.log_query(FEATURE, "Nmap", " ".join(cmd[1:]), "error", "", f"{type(e).__name__}; "
                          + ("giving up" if light else "retrying with lighter profile"))
            attempts.append(f"{'light' if light else 'full'} failed")
            ip, ports, qid = None, None, None
    if ports is None:
        ctx.add_finding(FEATURE, "Nmap failed - port check incomplete", "; ".join(attempts), 1, 1, "low", "Nmap",
                        key=f"{FEATURE}:nmap:failed", category="gap")
        return {"target": ctx.target, "ip": None, "ports": [], "ran": False, "status": "failed"}

    bad = _intercepted(ctx, exe, ports)
    if bad:
        ports = [p for p in ports if p["port"] not in bad]
        ctx.add_finding(FEATURE, f"Ports {', '.join(map(str, sorted(bad)))} ignored: answered by the scanning network",
                        f"The same ports were 'open' on the unused address {CONTROL_IP}, so a local antivirus or ISP "
                        "proxy answered them, not the target.", 1, 1, "high", "Nmap control",
                        key=f"{FEATURE}:nmap:intercepted", category="gap",
                        why="Coverage note: removes false open ports caused by the scanner's own network")
    wrapped = [p["port"] for p in ports if p["service"] == "tcpwrapped"]
    if len(wrapped) > 20:      # a proxy/firewall that accepts every port is not 20+ real services
        ports = [p for p in ports if p["service"] != "tcpwrapped"]
        ctx.add_finding(FEATURE, f"{len(wrapped)} ports accept connections but show no service (tcpwrapped)",
                        "The target's firewall or proxy accepts a TCP connection on almost every port and then "
                        "closes it, so these ports are not counted as open services.", 1, 1, "high", "Nmap",
                        query_id=qid, key=f"{FEATURE}:nmap:tcpwrapped", category="gap",
                        why="Coverage note: a connection that closes with no service is not a real open port")
    if ctx.strict and len(ports) > 20:      # same case without -sV: a firewall answers on every port
        accepted, ports = len(ports), [p for p in ports if p["port"] in (80, 443)]
        ctx.add_finding(FEATURE, f"{accepted} ports accept connections: most likely the firewall, not real services",
                        "Only 80 and 443 are kept. Versions are not probed on this target, so the others cannot be "
                        "confirmed.", 1, 1, "high", "Nmap", query_id=qid, key=f"{FEATURE}:nmap:tcpwrapped",
                        category="gap", why="Coverage note: an accepted connection alone does not prove a real service")
    for p in ports:
        sev = RISKY.get(p["service"], 1)
        ctx.add_finding(FEATURE, f"Open port {p['port']}/{p['proto']} {p['service']}", p["version"] or "version unknown",
                        sev, 4 if sev >= 4 else 2, "medium" if ctx.strict else "high", "Nmap", query_id=qid,
                        recommendation="Close or firewall the service." if sev >= 3 else "Expected service; keep patched.",
                        key=f"{FEATURE}:nmap:{p['port']}/{p['proto']}",
                        category="exposed_risky_port" if sev >= 3 else "exposed_web",
                        why="Open in Nmap; the service name comes from the port number, not probed: medium confidence"
                        if ctx.strict else "Confirmed open by Nmap (active): high confidence")
        _script_findings(ctx, p, qid)
    if not ports:
        ctx.no_evidence(FEATURE, "open TCP ports (top 1000)" if not ctx.light else "open TCP ports (top 100)", "Nmap", qid)
    return {"target": ctx.target, "ip": ip, "ran": True, "status": attempts[-1], "ports_scanned": 1000 if attempts[-1] == "full" else 100,
            "ports": [{k: v for k, v in p.items() if k != "scripts"} for p in ports],
            "scripts_run": sorted({s for p in ports for s in p["scripts"]})}


def _script_findings(ctx, p, qid):
    """Turn safe NSE script output into findings."""
    s, where = p["scripts"], f"{ctx.target}:{p['port']}"
    out = s.get("ssl-enum-ciphers", "")
    if out:
        old = [v for v in ("SSLv3", "TLSv1.0", "TLSv1.1") if v in out]
        grade = re.search(r"least strength: ([A-F])", out)
        if old:
            ctx.add_finding(FEATURE, f"Old TLS versions enabled on {where}: {', '.join(old)}", out[:1500], 3, 3, "high",
                            "Nmap ssl-enum-ciphers", query_id=qid, key=f"{FEATURE}:tls-old:{p['port']}", category="tls_weak",
                            why="Deprecated protocols allow downgrade/weak-crypto attacks: severity 3")
        if grade and grade.group(1) > "A":
            ctx.add_finding(FEATURE, f"Weak cipher suites on {where} (grade {grade.group(1)})", out[:1500],
                            3 if grade.group(1) in "BC" else 4, 3, "high", "Nmap ssl-enum-ciphers", query_id=qid,
                            key=f"{FEATURE}:tls-cipher:{p['port']}", category="tls_weak",
                            why=f"Nmap cipher grade {grade.group(1)} (A is best)")
    if "Anonymous FTP login allowed" in s.get("ftp-anon", ""):
        ctx.add_finding(FEATURE, f"Anonymous FTP login allowed on {where}", s["ftp-anon"][:800], 4, 4, "high",
                        "Nmap ftp-anon", query_id=qid, key=f"{FEATURE}:ftp-anon:{p['port']}", category="ftp_anon",
                        why="Anyone can log in and read (maybe write) files: severity 4, impact 4")
    smb = s.get("smb-security-mode", "") + s.get("smb2-security-mode", "")
    if re.search(r"signing (disabled|enabled but not required)|not required", smb):
        ctx.add_finding(FEATURE, f"SMB signing not required on {where}", smb[:800], 3, 4, "high", "Nmap smb-security-mode",
                        query_id=qid, key=f"{FEATURE}:smb-signing:{p['port']}", category="smb_signing",
                        why="Allows NTLM relay attacks: severity 3, impact 4")
    if "password" in s.get("ssh-auth-methods", ""):
        ctx.add_finding(FEATURE, f"SSH accepts passwords on {where}", s["ssh-auth-methods"][:500], 2, 3, "high",
                        "Nmap ssh-auth-methods", query_id=qid, key=f"{FEATURE}:ssh-password:{p['port']}",
                        category="ssh_password", why="Password login can be brute-forced: severity 2")
    hdr = s.get("http-server-header", "")
    if re.search(r"\d+\.\d+", hdr):
        ctx.add_finding(FEATURE, f"Server version disclosed on {where}: {hdr.strip()[:80]}", hdr[:300], 2, 2, "high",
                        "Nmap http-server-header", query_id=qid, key=f"{FEATURE}:banner:{p['port']}",
                        category="info_disclosure", why="Exact versions help attackers choose exploits: severity 2")


def _web_urls(ctx, ports):
    urls = []
    for p in ports:
        if p["service"] in WEB or p["port"] in (80, 443, 8080, 8443, 8000, 8888):
            https = p["tunnel"] == "ssl" or "https" in p["service"] or p["port"] in (443, 8443)
            urls.append(f"{'https' if https else 'http'}://{ctx.target}:{p['port']}")
    return urls


def nuclei(ctx, urls):
    if ctx.light:
        ctx.log_query(FEATURE, "Nuclei", "-", "skipped", "", "Light profile: template scanning not run.")
        return None
    exe = shutil.which("nuclei")
    if not exe:
        ctx.log_query(FEATURE, "Nuclei", "nuclei (not found)", "not-installed", "", "Install Nuclei (optional).")
        return None   # None = Nuclei did not run (different from "ran and found nothing")
    if not urls:
        ctx.log_query(FEATURE, "Nuclei", "-", "skipped", "", "No web service found to test.")
        return []
    with tempfile.TemporaryDirectory() as tmp:
        lst = Path(tmp) / "urls.txt"
        lst.write_text("\n".join(urls))
        # -ni (no interactsh): no external OAST callbacks, so no traffic leaves to a third party.
        # -duc (disable update check): never phone home / self-update mid-scan (works offline on the VPS).
        # Excluded tags keep it non-destructive: no DoS, fuzzing, intrusive or brute-force templates.
        cmd = [exe, "-l", str(lst), "-jsonl", "-silent", "-ni", "-duc",
               "-tags", "cve,misconfig,exposure,exposures,tech,ssl,default-login-check",
               "-etags", "dos,fuzz,intrusive,brute-force,bruteforce", "-severity", "info,low,medium,high,critical",
               "-rl", "50", "-c", "10", "-timeout", "10", "-retries", "2"]
        tpl = Path(NUCLEI_TEMPLATES) if NUCLEI_TEMPLATES else None
        if tpl and tpl.is_dir() and next(tpl.rglob("*.yaml"), None):   # bundled template copy (Docker image)
            cmd += ["-t", NUCLEI_TEMPLATES]   # if the dir is missing/empty, fall back to Nuclei's own templates
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            ctx.log_query(FEATURE, "Nuclei", " ".join(cmd[1:]), "timeout", "", "Partial results lost; increase timeout.")
            return []
    qid = ctx.log_query(FEATURE, "Nuclei", " ".join(cmd[1:]) + f"  # targets: {', '.join(urls)}", f"exit {r.returncode}", r.stdout)
    sev_map = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    out = []
    for line in r.stdout.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        info = j.get("info", {})
        sev = sev_map.get(info.get("severity", "info"), 1)
        cves = [c.upper() for c in (info.get("classification") or {}).get("cve-id") or []]
        tid = str(j.get("template-id", ""))
        if tid.upper().startswith("CVE-"):
            cves.append(tid.upper())
        out.append({"template": tid, "severity": info.get("severity"), "matched": j.get("matched-at"),
                    "cves": sorted(set(cves))})
        ctx.add_finding(FEATURE, f"Nuclei: {info.get('name', tid)}", f"{j.get('matched-at', '')}\n{info.get('description', '')[:500]}",
                        sev, 3, "high", "Nuclei", query_id=qid,
                        recommendation=info.get("remediation") or "Fix the misconfiguration.",
                        key=f"{FEATURE}:nuclei:{tid}:{j.get('matched-at')}", category="nuclei",
                        why=f"Nuclei template severity {info.get('severity')}, confirmed by an active check")
    if not out:
        ctx.no_evidence(FEATURE, "Nuclei template matches", "Nuclei", qid)
    return out


def run(ctx) -> dict:
    result, coverage = {}, {}
    for name, fn in (("nmap", lambda: nmap(ctx)),
                     ("web", lambda: tls_http.run(ctx, _web_urls(ctx, result.get("nmap", {}).get("ports", []))
                                                  or [f"https://{ctx.target}", f"http://{ctx.target}"])),
                     ("protection", lambda: waf_check.run(ctx, _web_urls(ctx, result.get("nmap", {}).get("ports", []))
                                                          or [f"https://{ctx.target}", f"http://{ctx.target}"])),
                     ("nuclei", lambda: nuclei(ctx, _web_urls(ctx, result.get("nmap", {}).get("ports", []))))):
        try:
            result[name] = fn()
            coverage[name] = ("skipped (light profile)" if result[name] is None and name == "nuclei" and ctx.light else
                              "not installed" if result[name] is None else
                              result[name].get("status", "ok") if isinstance(result[name], dict) else "ok")
        except Exception as e:                       # keep partial results from the other tools
            ctx.log_query(FEATURE, name, "internal", "error", "", f"{type(e).__name__}: {e}")
            result[name] = None if name == "nuclei" else {}
            coverage[name] = f"failed ({type(e).__name__})"
    nm = result.get("nmap") or {}
    coverage.update(ports_scanned=nm.get("ports_scanned", 0), open_ports=len(nm.get("ports", [])),
                    nse_scripts=len(nm.get("scripts_run", [])), web_urls=len((result.get("web") or {}).get("urls", [])),
                    nuclei_matches=len(result.get("nuclei") or []))
    coverage["target"] = ctx.target
    coverage["profile"] = "light (rate-limited)" if ctx.light else "full"
    result["coverage"] = coverage
    return result
