"""Domain ownership verification - unlocks ACTIVE checks on a domain the user really controls.

Nothing is hard-coded: every check is done LIVE, the same way Google Search Console / Let's Encrypt do it.
The user proves control with ONE of:
  1. DNS TXT record  _unseen-verify.<domain>  =  unseen-verification=<token>
     -> queried live on 3 independent public resolvers (Cloudflare, Google, Quad9);
        at least 2 must return the token (protects against one cached/poisoned answer).
  2. HTTPS file  https://<domain>/.well-known/unseen-verification.txt  containing the same line
     -> fetched live with TLS certificate validation and NO redirects (must be served by the domain itself).
Rules:
  * A token is random (128-bit) and expires 48 h after it is issued if not used -> then a new one is issued.
  * A successful proof is valid for 30 days; before every ACTIVE scan the proof is re-checked live,
    so removing the TXT record / file immediately removes active access.
  * Every attempt is saved in verification_log with each step, timing and a SHA-256 of the evidence.
"""
import ipaddress
import json
import secrets
import socket
import time
from datetime import datetime, timedelta, timezone

import dns.resolver
import httpx

from . import db
from .config import USER_AGENT
from .evidence import sha256

VALID_DAYS = 30
TOKEN_HOURS = 48
FILE_MAX_BYTES = 500         # the proof file is one short line
FILE_MAX_SECONDS = 10
RESOLVERS = [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")]
DNS_QUORUM = 2


def _ts(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def start(user_id: int, domain: str, renew: bool = False) -> dict:
    """Issue (or re-use) a token. An expired or renewed token is replaced and the old proof is cleared."""
    row = db.one("SELECT * FROM verifications WHERE user_id=? AND domain=?", (user_id, domain))
    expired = row and not row["verified_at"] and _now() - _ts(row["created_at"]) > timedelta(hours=TOKEN_HOURS)
    if not row:
        db.execute("INSERT INTO verifications(user_id, domain, token, created_at) VALUES (?,?,?,?)",
                   (user_id, domain, secrets.token_hex(16), db.now()))
    elif renew or expired:
        db.execute("UPDATE verifications SET token=?, created_at=?, verified_at=NULL, method=NULL WHERE id=?",
                   (secrets.token_hex(16), db.now(), row["id"]))
    return status(user_id, domain)


def revoke(user_id: int, domain: str) -> None:
    db.execute("DELETE FROM verifications WHERE user_id=? AND domain=?", (user_id, domain))


def instructions(domain: str, token: str) -> dict:
    value = f"unseen-verification={token}"
    return {"domain": domain, "value": value,
            "dns": {"type": "TXT", "name": f"_unseen-verify.{domain}", "value": value},
            "file": {"url": f"https://{domain}/.well-known/unseen-verification.txt", "content": value}}


def status(user_id: int, domain: str) -> dict:
    row = db.one("SELECT * FROM verifications WHERE user_id=? AND domain=?", (user_id, domain))
    if not row:
        return {"domain": domain, "state": "none"}
    out = {"domain": domain, "method": row["method"], "issued_at": row["created_at"],
           "verified_at": row["verified_at"], "instructions": instructions(domain, row["token"])}
    if row["verified_at"]:
        until = _ts(row["verified_at"]) + timedelta(days=VALID_DAYS)
        out.update(state="verified" if _now() < until else "proof-expired", valid_until=until.strftime("%Y-%m-%dT%H:%M:%SZ"))
    else:
        until = _ts(row["created_at"]) + timedelta(hours=TOKEN_HOURS)
        out.update(state="pending" if _now() < until else "token-expired",
                   token_expires=until.strftime("%Y-%m-%dT%H:%M:%SZ"))
    out["attempts"] = db.rows("SELECT ts, reason, verified, method, steps, sha256 FROM verification_log "
                              "WHERE user_id=? AND domain=? ORDER BY id DESC LIMIT 5", (user_id, domain))
    for a in out["attempts"]:
        a["steps"] = json.loads(a["steps"])
    return out


# ---------------- live checks ----------------
def _dns_step(name: str, label: str, ip: str, value: str) -> dict:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [ip]
    r.lifetime = 6
    t = time.perf_counter()
    step = {"check": f"DNS TXT {name} @ {label} ({ip})", "kind": "dns"}
    try:
        ans = r.resolve(name, "TXT")
        records = ["".join(s.decode(errors="ignore") for s in a.strings) for a in ans]
        step.update(ok=value in [x.strip() for x in records], result=f"{len(records)} TXT record(s)",
                    seen=[x[:80] for x in records][:5], ttl=ans.rrset.ttl)
    except dns.resolver.NXDOMAIN:
        step.update(ok=False, result="NXDOMAIN - record does not exist")
    except dns.resolver.NoAnswer:
        step.update(ok=False, result="No TXT record")
    except Exception as e:
        step.update(ok=False, result=f"Resolver error: {type(e).__name__}")
    step["ms"] = round((time.perf_counter() - t) * 1000)
    return step


def _file_step(domain: str, value: str) -> dict:
    url = f"https://{domain}/.well-known/unseen-verification.txt"
    step = {"check": f"HTTPS GET {url}", "kind": "https"}
    t = time.perf_counter()
    try:
        # The address must be public: a domain pointed at our own network must not make the server call itself.
        ips = {i[4][0] for i in socket.getaddrinfo(domain, 443)}
        if not all(ipaddress.ip_address(ip).is_global for ip in ips):
            return {**step, "ok": False, "result": "The domain points to a private address", "ms": 0}
        # verify=True (default): a valid TLS certificate for the domain is required. No redirects allowed.
        # Read only the start of the reply: the file is on the user's own server, which could send without end.
        data = b""
        with httpx.stream("GET", url, timeout=10, follow_redirects=False,
                          headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}) as r:
            for chunk in r.iter_raw(FILE_MAX_BYTES):
                data += chunk
                if len(data) >= FILE_MAX_BYTES or time.perf_counter() - t > FILE_MAX_SECONDS:
                    break
        body = data[:FILE_MAX_BYTES].decode("utf-8", "ignore")
        if 300 <= r.status_code < 400:
            step.update(ok=False, result=f"HTTP {r.status_code} redirect refused (file must be on the domain itself)")
        else:
            step.update(ok=r.status_code == 200 and value in body, result=f"HTTP {r.status_code}, TLS valid, "
                        f"{'token found' if value in body else 'token not found'} in file")
    except httpx.ConnectError as e:
        step.update(ok=False, result="Connection/TLS failed" + (" (certificate invalid)" if "CERTIFICATE" in str(e).upper() else ""))
    except httpx.HTTPError as e:
        step.update(ok=False, result=f"HTTP error: {type(e).__name__}")
    except OSError:
        step.update(ok=False, result="The domain does not resolve")
    step["ms"] = round((time.perf_counter() - t) * 1000)
    return step


def check(user_id: int, domain: str, reason: str = "manual check") -> dict:
    """Run the live verification, store every step as evidence, return the trace."""
    row = db.one("SELECT * FROM verifications WHERE user_id=? AND domain=?", (user_id, domain))
    if not row:
        return {"verified": False, "reason": "Get a verification token first.", "steps": []}
    if not row["verified_at"] and _now() - _ts(row["created_at"]) > timedelta(hours=TOKEN_HOURS):
        return {"verified": False, "reason": "Token expired (48 h). Get a new token.", "steps": []}
    value = f"unseen-verification={row['token']}"
    name = f"_unseen-verify.{domain}"
    steps = [_dns_step(name, label, ip, value) for label, ip in RESOLVERS]
    hits = sum(1 for s in steps if s["ok"])
    steps.append({"check": f"DNS quorum: {hits}/{len(RESOLVERS)} resolvers returned the token (need {DNS_QUORUM})",
                  "kind": "quorum", "ok": hits >= DNS_QUORUM, "result": "passed" if hits >= DNS_QUORUM else "not met", "ms": 0})
    method = "dns" if hits >= DNS_QUORUM else None
    if not method:
        fs = _file_step(domain, value)
        steps.append(fs)
        method = "file" if fs["ok"] else None
    verified = method is not None
    evidence = json.dumps({"domain": domain, "steps": steps, "ts": db.now()}, sort_keys=True)
    h = sha256(evidence)
    db.execute("INSERT INTO verification_log(user_id, domain, ts, reason, verified, method, steps, sha256) "
               "VALUES (?,?,?,?,?,?,?,?)", (user_id, domain, db.now(), reason, int(verified), method,
                                             json.dumps(steps), h))
    if verified:
        db.execute("UPDATE verifications SET verified_at=?, method=? WHERE id=?", (db.now(), method, row["id"]))
    elif row["verified_at"]:
        db.execute("UPDATE verifications SET verified_at=NULL, method=NULL WHERE id=?", (row["id"],))  # proof removed
    return {"verified": verified, "method": method, "steps": steps, "sha256": h,
            "reason": "Ownership proven." if verified else
                      "Token not found yet. DNS changes can take a few minutes; check the record name and value."}


def is_verified(user_id: int | None, domain: str) -> bool:
    if user_id is None:
        return False
    row = db.one("SELECT verified_at FROM verifications WHERE user_id=? AND domain=? AND verified_at IS NOT NULL",
                 (user_id, domain))
    return bool(row) and _now() - _ts(row["verified_at"]) < timedelta(days=VALID_DAYS)
