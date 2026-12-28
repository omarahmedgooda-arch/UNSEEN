"""Active web checks in plain Python (no extra tools): TLS certificate, TLS versions,
HTTP security headers, cookie flags, HTTP->HTTPS redirect. One normal request per URL (non-destructive)."""
import socket
import time
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

FEATURE = "lab"
HEADERS = {
    "strict-transport-security": ("HSTS missing", 3, "Browsers may be downgraded to HTTP (SSL stripping)."),
    "content-security-policy": ("Content-Security-Policy missing", 2, "No defence-in-depth against XSS."),
    "x-frame-options": ("X-Frame-Options missing", 2, "Page can be framed (clickjacking)."),
    "x-content-type-options": ("X-Content-Type-Options missing", 1, "MIME sniffing not disabled."),
    "referrer-policy": ("Referrer-Policy missing", 1, "Full URLs may leak to other sites."),
}


def _cert(ctx, host, port):
    ctxssl = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctxssl.wrap_socket(s, server_hostname=host) as t:
            c = t.getpeercert()
            exp = datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            issuer = dict(x[0] for x in c["issuer"]).get("organizationName", "?")
            ctx.log_query(FEATURE, "TLS", f"tls://{host}:{port}", "ok", f"{t.version()} issuer={issuer} notAfter={c['notAfter']}")
            if days < 21:
                ctx.add_finding(FEATURE, f"TLS certificate expires in {days} days ({host}:{port})", f"Issuer {issuer}",
                                3 if days < 7 else 2, 3, "high", "TLS check", key=f"{FEATURE}:cert-expiry:{port}",
                                category="cert_issue", why="Expired certificates break trust and teach users to click through warnings")
            return {"valid": True, "version": t.version(), "issuer": issuer, "days_left": days}
    except ssl.SSLCertVerificationError as e:
        ctx.log_query(FEATURE, "TLS", f"tls://{host}:{port}", "invalid-cert", "", e.verify_message or str(e))
        ctx.add_finding(FEATURE, f"Invalid TLS certificate on {host}:{port}", e.verify_message or str(e), 3, 3, "high",
                        "TLS check", key=f"{FEATURE}:cert-invalid:{port}", category="cert_issue",
                        why="Invalid certificate (self-signed, expired or wrong name): users cannot detect MITM")
        return {"valid": False}
    except (OSError, ssl.SSLError) as e:
        ctx.log_query(FEATURE, "TLS", f"tls://{host}:{port}", "error", "", type(e).__name__)
        return None


def _old_tls(ctx, host, port):
    """Does the server still accept TLS 1.0 / 1.1? (only if this Python/OpenSSL can still offer them)"""
    accepted = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        try:
            c.minimum_version = c.maximum_version = ver
            c.set_ciphers("ALL:@SECLEVEL=0")
            time.sleep(ctx.delay)                  # each version is one more connection
            with socket.create_connection((host, port), timeout=6) as s, c.wrap_socket(s, server_hostname=host):
                accepted.append(name)
        except (ssl.SSLError, OSError, ValueError):
            pass
    if accepted:
        ctx.add_finding(FEATURE, f"Server accepts {', '.join(accepted)} ({host}:{port})", "", 3, 3, "high", "TLS check",
                        key=f"{FEATURE}:tls-old:{port}", category="tls_weak", why="Deprecated TLS versions: severity 3")


def run(ctx, urls) -> dict:
    checked = []
    for url in dict.fromkeys(urls):
        u = urlparse(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        time.sleep(ctx.delay)                      # bug bounty rate limit (0 for the lab)
        try:
            r = httpx.get(url, timeout=10, follow_redirects=False, verify=False, headers=ctx.http_headers)
        except httpx.HTTPError as e:
            ctx.log_query(FEATURE, "HTTP check", url, "error", "", type(e).__name__)
            continue
        qid = ctx.log_query(FEATURE, "HTTP check", url, str(r.status_code),
                            "\n".join(f"{k}: {v}" for k, v in r.headers.items()))
        checked.append(url)
        if u.scheme == "https":
            time.sleep(ctx.delay)
            _cert(ctx, u.hostname, port)
            _old_tls(ctx, u.hostname, port)
            for h, (title, sev, why) in HEADERS.items():
                if h not in r.headers:
                    ctx.add_finding(FEATURE, f"{title} ({u.hostname}:{port})", why, sev, 2, "high", "HTTP check",
                                    query_id=qid, key=f"{FEATURE}:hdr:{h}:{port}", category="headers_missing", why=why)
        else:
            loc = r.headers.get("location", "")
            if not (300 <= r.status_code < 400 and loc.startswith("https://")):
                ctx.add_finding(FEATURE, f"HTTP without redirect to HTTPS ({u.hostname}:{port})",
                                f"Status {r.status_code}. Credentials and cookies can travel in clear text.", 3, 3, "high",
                                "HTTP check", query_id=qid, key=f"{FEATURE}:no-https:{port}", category="no_https",
                                why="Clear-text HTTP can be sniffed or modified: severity 3")
        for c in r.headers.get_list("set-cookie"):
            low = c.lower()
            missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
            if missing:
                name = c.split("=", 1)[0]
                ctx.add_finding(FEATURE, f"Cookie {name} without {', '.join(missing)} ({u.hostname}:{port})", "",
                                2, 3, "high", "HTTP check", query_id=qid, key=f"{FEATURE}:cookie:{name}:{port}",
                                category="cookie_flags", why="Session cookies can be stolen or sent cross-site")
        server = r.headers.get("server", "")
        if any(ch.isdigit() for ch in server):
            ctx.add_finding(FEATURE, f"Server version disclosed: {server[:80]} ({u.hostname}:{port})", "", 2, 2, "high",
                            "HTTP check", query_id=qid, key=f"{FEATURE}:banner:{port}", category="info_disclosure",
                            why="Exact versions help attackers choose exploits: severity 2")
    return {"urls": checked, "status": "ok" if checked else "no web service answered"}
