"""Domain access requests: how a normal user gets a new domain approved.

  1. The user asks for a domain and says why            -> status 'pending'
  2. The admin approves or rejects it                   -> 'approved' / 'rejected' (an approval can be withdrawn -> 'revoked')
  3. When approving, the admin chooses:
       Passive only      -> passive scans of that domain, for that user only
       Passive + Active  -> passive now; active only after the user proves the domain is theirs (ownership.py)

Every step is written to the scope log, like the written authorisations the admin records.
"""
import time

from fastapi import HTTPException

from . import bounty, db, ownership, scope
from .config import LAB_TARGETS, MOCK_DOMAINS

MAX_PENDING = 3          # open requests per user
MAX_PER_DAY = 10         # requests per user in 24 hours
# Public mail providers are never approved: it would let a user look up any stranger's address.
PUBLIC_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
               "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "gmx.com", "mail.com", "yandex.com"}


def is_approved(user_id: int | None, domain: str) -> bool:
    return approved(user_id, domain) is not None


def approved(user_id: int | None, domain: str):
    return db.one("SELECT * FROM access_requests WHERE user_id=? AND domain=? AND status='approved' "
                  "ORDER BY id DESC LIMIT 1", (user_id, domain))


def create(user: dict, domain: str, reason: str) -> dict:
    d, reason = scope.normalize(domain), " ".join((reason or "").split())
    if not scope.is_valid(d):
        raise HTTPException(400, "Enter a valid domain, for example example.com.")
    if user["role"] == "admin":
        raise HTTPException(400, "You are the admin: record a written authorisation instead.")
    if d in PUBLIC_MAIL:
        raise HTTPException(400, f"{d} is a public email provider, so it cannot be requested.")
    if d in MOCK_DOMAINS + LAB_TARGETS or bounty.find(d) or is_approved(user["id"], d):
        raise HTTPException(400, f"{d} is already allowed. You can scan it now.")
    if not 5 <= len(reason) <= 300:
        raise HTTPException(400, "Say why in 5 to 300 characters.")
    mine = db.rows("SELECT domain, status, created_at FROM access_requests WHERE user_id=?", (user["id"],))
    if any(r["domain"] == d and r["status"] == "pending" for r in mine):
        raise HTTPException(409, f"You already asked for {d}. Wait for the admin's answer.")
    if sum(r["status"] == "pending" for r in mine) >= MAX_PENDING:
        raise HTTPException(429, f"You have {MAX_PENDING} requests waiting. Wait for an answer first.")
    day_ago = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
    if sum(r["created_at"] > day_ago for r in mine) >= MAX_PER_DAY:
        raise HTTPException(429, "Too many requests today. Try again tomorrow.")
    rid = db.execute("INSERT INTO access_requests(user_id, domain, reason, status, created_at) VALUES (?,?,?,?,?)",
                     (user["id"], d, reason, "pending", db.now()))
    scope.log(d, "request", "REQUESTED", f"Request #{rid}: {reason}", user["id"])
    return {"id": rid, "domain": d, "status": "pending"}


def review(rid: int, admin: dict, approve: bool, active: bool = False) -> dict:
    """Admin only (checked by the route). Pending -> approved/rejected. An approved request can change between
    passive and active, or be withdrawn (revoked)."""
    r = db.one("SELECT * FROM access_requests WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "Request not found")
    if r["user_id"] == admin["id"]:
        raise HTTPException(403, "You cannot review your own request.")
    if r["status"] not in ("pending", "approved"):
        raise HTTPException(400, f"This request is already {r['status']}.")
    new = "approved" if approve else "rejected" if r["status"] == "pending" else "revoked"
    active = approve and active
    db.execute("UPDATE access_requests SET status=?, active=?, reviewed_by=?, reviewed_at=? WHERE id=?",
               (new, int(active), admin["id"], db.now(), rid))
    kind = ": passive + active after domain verification" if active else ": passive only" if approve else ""
    scope.log(r["domain"], "request", new.upper(), f"Request #{rid} {new} by admin id {admin['id']}{kind}.", r["user_id"])
    if active:
        ownership.start(r["user_id"], r["domain"])        # so the user sees the exact DNS record to add
    return {"id": rid, "domain": r["domain"], "status": new, "active": active}


def listing(user: dict) -> list[dict]:
    """The admin sees every request; a user sees only their own."""
    where, params = ("", ()) if user["role"] == "admin" else ("WHERE a.user_id=?", (user["id"],))
    out = db.rows("SELECT a.id, a.user_id, a.domain, a.reason, a.status, a.active, a.created_at, a.reviewed_at, "
                  f"u.username AS requester FROM access_requests a JOIN users u ON u.id=a.user_id {where} "
                  "ORDER BY a.status='pending' DESC, a.id DESC LIMIT 200", params)
    for r in out:
        uid = r.pop("user_id")
        if r["status"] == "approved" and r["active"]:
            v = ownership.status(uid, r["domain"])
            r["verified"] = v["state"] == "verified"
            if uid == user["id"]:                          # the token is shown to its owner only
                r["verification"] = v
    return out
