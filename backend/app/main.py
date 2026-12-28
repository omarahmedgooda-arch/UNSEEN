"""UNSEEN beta - FastAPI backend."""
import json
import re
import tempfile
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from urllib.parse import urlencode

from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import (access_requests, auth, bounty, db, diff, engagements, google_auth, ownership, plain, remediation, report,
               risk, scope)
from .config import (FRONTEND_DIST, LAB_TARGETS, MOCK_DOMAINS, OPEN_REGISTER, SCANS_PER_DAY, SCANS_PER_WEEK,
                     keys_status)
from .evidence import ScanContext, sha256
from .scanner import run_scan
from .sources.documents import metadata_for_file

app = FastAPI(title="UNSEEN beta", version="0.2.0", docs_url=None, redoc_url=None)
db.init_db()
risk.refresh_scores()

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_scan_times: dict[int, list[float]] = {}


@app.middleware("http")
async def security(request: Request, call_next):
    # CSRF: state-changing API calls must come from our own frontend (custom header).
    if (request.url.path.startswith("/api/") and request.method not in SAFE_METHODS
            and request.headers.get("x-requested-with") != "unseen"):
        return Response('{"detail":"Missing X-Requested-With header (CSRF protection)."}', 403,
                        media_type="application/json")
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' "
                                               "'unsafe-inline'; script-src 'self'; frame-ancestors 'none'")
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


class Credentials(BaseModel):
    username: str
    password: str


class AuthIn(BaseModel):
    domain: str
    approved_by: str
    reference: str
    note: str = ""


class DomainIn(BaseModel):
    domain: str
    renew: bool = False


class ScanIn(BaseModel):
    domain: str
    mode: str = "passive"          # passive | active
    emails: list[str] = []


@app.get("/api/health")
def health():
    return {"status": "ok", "lab_targets": LAB_TARGETS, "api_keys": keys_status(),
            "google_login": google_auth.enabled(), "signup_open": OPEN_REGISTER and not auth.google_only(),
            "password_login": auth.password_login_on(),
            "setup_needed": db.one("SELECT id FROM users LIMIT 1") is None}


@app.post("/api/keys/test")
def keys_test(user=Depends(auth.current_user)):
    """Admin only: one live call per API key in .env. Returns ok / error, never the key itself."""
    auth.require_admin(user)
    from . import keycheck
    return keycheck.run()


@app.get("/api/sources/usage")
def sources_usage(check: bool = False, user=Depends(auth.current_user)):
    """Admin only: each source's limit, our usage (today / this month), last result.
    With ?check=true, one small live call per source (real quota for keyed sources). Keys are never returned."""
    auth.require_admin(user)
    from . import apiusage
    return apiusage.report(check)


# ---------------- Accounts ----------------
def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


@app.post("/api/auth/register")
def register(c: Credentials, request: Request):
    # The very first account is the admin. After that: the admin adds users, or anyone signs up when
    # UNSEEN_OPEN_REGISTER=true. A new account is always a normal user (see auth.register).
    if auth.google_only():
        raise HTTPException(403, "Sign in with Google to create an account.")
    if db.one("SELECT id FROM users LIMIT 1"):
        try:
            auth.require_admin(auth.current_user(request))
        except HTTPException:
            if not OPEN_REGISTER:
                raise
            if c.username.strip().lower() in auth.RESERVED_NAMES:
                raise HTTPException(400, "This username is not available.")
            auth.limit(f"register:{_ip(request)}", 10, 3600, "Too many new accounts from this network. Try again in an hour.")
    return auth.register(c.username, c.password)


@app.get("/api/auth/google/start")
def google_start(request: Request):
    # The state cookie must be set on the same host Google sends the user back to (UNSEEN_PUBLIC_URL),
    # so if the app was opened as 127.0.0.1 we first hop to localhost.
    if str(request.base_url).rstrip("/") != google_auth.PUBLIC_URL:
        return RedirectResponse(f"{google_auth.PUBLIC_URL}/api/auth/google/start", 302)
    url, state = google_auth.start_url()
    r = RedirectResponse(url, 302)
    # Lax (not Strict) so the cookie comes back when Google redirects the browser to our callback.
    r.set_cookie(google_auth.STATE_COOKIE, state, httponly=True, samesite="lax", max_age=600,
                 secure=request.url.scheme == "https")
    return r


@app.get("/api/auth/google/callback")
def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    try:
        if error or not code:
            raise HTTPException(400, "Google sign-in was cancelled.")
        uid = google_auth.finish(code, state, request.cookies.get(google_auth.STATE_COOKIE))
    except HTTPException as e:
        r = RedirectResponse("/app?" + urlencode({"login_error": e.detail}), 302)
        r.delete_cookie(google_auth.STATE_COOKIE)
        return r
    r = RedirectResponse("/app", 302)
    r.delete_cookie(google_auth.STATE_COOKIE)
    r.set_cookie(auth.COOKIE, auth.create_session(uid), httponly=True, samesite="lax",
                 secure=request.url.scheme == "https", max_age=auth.SESSION_HOURS * 3600)
    return r


class InviteIn(BaseModel):
    email: str


@app.post("/api/users/invite")
def invite(i: InviteIn, user=Depends(auth.current_user)):
    auth.require_admin(user)
    return google_auth.invite(i.email)


@app.post("/api/auth/login")
def login(c: Credentials, request: Request, response: Response):
    auth.limit(f"login:{_ip(request)}", 60, 600, "Too many sign-ins from this network. Try again in 10 minutes.")
    token = auth.login(c.username, c.password, _ip(request))
    response.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", max_age=auth.SESSION_HOURS * 3600)
    return {"ok": True}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    auth.logout(request.cookies.get(auth.COOKIE))
    response.delete_cookie(auth.COOKIE)
    return {"ok": True}


@app.get("/api/auth/me")
def me(user=Depends(auth.current_user)):
    return user


@app.get("/api/users")
def users(user=Depends(auth.current_user)):
    auth.require_admin(user)
    # Who signed up, when they were last seen, and how much they scan (customer data for the admin).
    return db.rows("SELECT u.id, u.username, u.role, u.email, u.created_at, u.last_login, "
                   "(SELECT COUNT(*) FROM scans s WHERE s.user_id=u.id) AS scans, "
                   "(SELECT MAX(started_at) FROM scans s WHERE s.user_id=u.id) AS last_scan, "
                   "(SELECT domain FROM scans s WHERE s.user_id=u.id ORDER BY id DESC LIMIT 1) AS last_domain, "
                   "(SELECT COUNT(*) FROM scope_log l WHERE l.user_id=u.id AND l.decision='BLOCKED') AS blocked "
                   "FROM users u ORDER BY u.id")


class RoleIn(BaseModel):
    role: str


@app.post("/api/users/{uid}/role")
def set_role(uid: int, r: RoleIn, user=Depends(auth.current_user)):
    auth.require_admin(user)
    if r.role not in ("admin", "user", "blocked"):
        raise HTTPException(400, "role must be admin, user or blocked")
    if uid == user["id"]:
        raise HTTPException(400, "You cannot change your own role.")
    db.execute("UPDATE users SET role=? WHERE id=?", (r.role, uid))
    return {"ok": True}


# ---------------- Scope Gate ----------------
@app.get("/api/scope")
def get_scope(user=Depends(auth.current_user)):
    ver = [ownership.status(user["id"], r["domain"])
           for r in db.rows("SELECT domain FROM verifications WHERE user_id=? ORDER BY id", (user["id"],))]
    if user["role"] == "admin":
        approved = db.rows("SELECT * FROM authorizations ORDER BY id")
        log = db.rows("SELECT * FROM scope_log ORDER BY id DESC LIMIT 200")
    else:                                   # a normal user sees the lab domains and their own decisions only
        approved = [a for a in db.rows("SELECT * FROM authorizations ORDER BY id") if a["domain"] in MOCK_DOMAINS]
        log = db.rows("SELECT * FROM scope_log WHERE user_id=? ORDER BY id DESC LIMIT 200", (user["id"],))
    return {"authorizations": approved, "log": log,
            "verifications": ver, "lab_targets": LAB_TARGETS, "mock_domains": MOCK_DOMAINS,
            "bounty_programs": bounty.public_list(user["role"] == "admin")}


class SiteIn(BaseModel):
    site: str                      # the exact host to scan, e.g. www.example.com
    policy: str                    # link to the policy, or who gave the written permission and when
    max_per_min: int = 60
    policy_read: bool = False      # "I read it and it allows automated scans of this site"


@app.post("/api/scope/sites")
def add_site(s: SiteIn, user=Depends(auth.current_user)):
    """Admin only: add a site for active scans, with the permission behind it. Works for admins only."""
    auth.require_admin(user)
    host = re.sub(r"^https?://", "", s.site.strip().lower()).split("/")[0].split(":")[0]
    d, policy = scope.normalize(host), " ".join(s.policy.split())[:300]
    if not scope.is_valid(host) or not scope.is_valid(d):
        raise HTTPException(400, "Enter one site, for example www.example.com.")
    if d in MOCK_DOMAINS + LAB_TARGETS:
        raise HTTPException(400, f"{d} is a lab domain. You can scan it now.")
    if not s.policy_read:
        raise HTTPException(400, "Confirm that you read the policy and it allows automated scans of this site.")
    if not scope.resolves_publicly(host):
        raise HTTPException(400, f"{host} does not point to a public address.")
    try:
        bounty.add_site(d, host, policy, s.max_per_min, user["id"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    scope.log(d, "active-site", "RECORDED", f"Active allowed for admins only on {host}, max {s.max_per_min} requests per "
                                            f"minute, by {user['username']}. Permission: {policy}", user["id"])
    return {"ok": True, "domain": d, "host": host}


@app.delete("/api/scope/sites/{domain}")
def remove_site(domain: str, user=Depends(auth.current_user)):
    auth.require_admin(user)
    bounty.remove_site(domain)
    scope.log(domain, "active-site", "REMOVED", f"Removed by {user['username']}", user["id"])
    return {"ok": True}


@app.post("/api/scope/authorize")
def authorize(a: AuthIn, user=Depends(auth.current_user)):
    auth.require_admin(user)
    d = scope.normalize(a.domain)
    if not scope.is_valid(d):
        raise HTTPException(400, "Invalid domain")
    if not a.approved_by.strip() or not a.reference.strip():
        raise HTTPException(400, "Written authorisation needs 'approved by' and a reference.")
    db.execute("INSERT OR REPLACE INTO authorizations(domain, approved_by, reference, note, created_at) "
               "VALUES (?,?,?,?,?)", (d, a.approved_by.strip(), a.reference.strip(), a.note, db.now()))
    scope.log(d, "authorize", "RECORDED", f"Written authorisation by {a.approved_by} ({a.reference}), "
                                          f"recorded by {user['username']}")
    return {"ok": True, "domain": d}


@app.delete("/api/scope/authorize/{domain}")
def revoke(domain: str, user=Depends(auth.current_user)):
    auth.require_admin(user)
    if domain in LAB_TARGETS + MOCK_DOMAINS:
        raise HTTPException(400, "Lab/mock domains cannot be removed.")
    db.execute("DELETE FROM authorizations WHERE domain=?", (domain,))
    scope.log(domain, "revoke", "RECORDED", f"Authorisation removed by {user['username']}")
    return {"ok": True}


# ---------------- Domain requests (user asks, admin approves) ----------------
class RequestIn(BaseModel):
    domain: str
    reason: str


class DecisionIn(BaseModel):
    approve: bool
    active: bool = False           # approve for passive only, or passive + active


@app.post("/api/requests")
def create_request(r: RequestIn, user=Depends(auth.current_user)):
    return access_requests.create(user, r.domain, r.reason)


@app.get("/api/requests")
def list_requests(user=Depends(auth.current_user)):
    return access_requests.listing(user)


@app.post("/api/requests/{rid}/review")
def review_request(rid: int, d: DecisionIn, user=Depends(auth.current_user)):
    auth.require_admin(user)
    return access_requests.review(rid, user, d.approve, d.active)


@app.post("/api/ownership/start")
def ownership_start(d: DomainIn, user=Depends(auth.current_user)):
    auth.limit(f"ownership:{user['id']}", 20, 86400, "Too many domains today. Try again tomorrow.")
    dom = scope.normalize(d.domain)
    if not scope.is_valid(dom):
        raise HTTPException(400, "Invalid domain")
    if dom in MOCK_DOMAINS or dom in LAB_TARGETS:
        raise HTTPException(400, "Lab/mock domains do not need ownership verification.")
    return ownership.start(user["id"], dom, renew=d.renew)


_check_times: dict[int, list[float]] = {}
_checking: set[int] = set()          # users with an ownership check in progress


@app.post("/api/ownership/check")
def ownership_check(d: DomainIn, user=Depends(auth.current_user)):
    now = time.time()
    recent = [t for t in _check_times.get(user["id"], []) if now - t < 60]
    if len(recent) >= 6:
        raise HTTPException(429, "Too many checks. Wait a minute.")
    if user["id"] in _checking:
        raise HTTPException(429, "Your last check is still running. Wait for it to finish.")
    _check_times[user["id"]] = recent + [now]
    dom = scope.normalize(d.domain)
    _checking.add(user["id"])
    try:
        r = ownership.check(user["id"], dom)
    finally:
        _checking.discard(user["id"])
    scope.log(dom, "ownership", "VERIFIED" if r["verified"] else "NOT VERIFIED",
              f"user {user['username']}: " + (f"proof via {r.get('method')} (evidence sha256 {r.get('sha256', '')[:16]}...)"
                                              if r["verified"] else r["reason"]))
    return r


@app.delete("/api/ownership/{domain}")
def ownership_revoke(domain: str, user=Depends(auth.current_user)):
    dom = scope.normalize(domain)
    if ownership.status(user["id"], dom)["state"] == "none":
        raise HTTPException(404, "There is no proof for this domain.")
    ownership.revoke(user["id"], dom)
    scope.log(dom, "ownership", "REVOKED", f"user {user['username']} removed the proof")
    return {"ok": True}


# ---------------- Authorised engagements (signed letter + four-eyes approval) ----------------
@app.post("/api/engagements")
async def create_engagement(domain: str = Form(...), approver_name: str = Form(...), approver_org: str = Form(""),
                            scope_note: str = Form(...), starts_at: str = Form(...), ends_at: str = Form(...),
                            letter: UploadFile = File(...), user=Depends(auth.current_user)):
    d = scope.normalize(domain)
    if not scope.is_valid(d):
        raise HTTPException(400, "Invalid domain")
    auth.limit(f"letter:{user['id']}", 5, 86400, "Too many letters today. Try again tomorrow.")
    data = await letter.read(5 * 1024 * 1024 + 1)
    r = engagements.create(user["id"], d, approver_name, approver_org, scope_note, starts_at, ends_at,
                           Path(letter.filename or "letter").name, data)
    scope.log(d, "engagement", "REQUESTED", f"#{r['id']} by {user['username']}, approver {approver_name}, "
                                            f"letter sha256 {r['letter_sha256'][:16]}...")
    return r


@app.get("/api/engagements")
def list_engagements(user=Depends(auth.current_user)):
    where, params = ("", ()) if user["role"] == "admin" else ("WHERE e.user_id=?", (user["id"],))
    rows = db.rows("SELECT e.*, u.username AS requester, r.username AS reviewer FROM engagements e "
                   "JOIN users u ON u.id=e.user_id LEFT JOIN users r ON r.id=e.reviewed_by "
                   f"{where} ORDER BY e.id DESC", params)
    now = db.now()
    for e in rows:
        e["live"] = e["status"] == "approved" and e["starts_at"] <= now <= e["ends_at"]
        e.pop("letter_name", None)
    return rows


class ReviewIn(BaseModel):
    approve: bool
    note: str = ""


@app.post("/api/engagements/{eid}/review")
def review_engagement(eid: int, r: ReviewIn, user=Depends(auth.current_user)):
    auth.require_admin(user)
    out = engagements.review(eid, user, r.approve, r.note)
    e = db.one("SELECT domain FROM engagements WHERE id=?", (eid,))
    scope.log(e["domain"], "engagement", out["status"].upper(), f"#{eid} reviewed by {user['username']}: {r.note}")
    return out


@app.get("/api/engagements/{eid}/letter")
def get_letter(eid: int, user=Depends(auth.current_user)):
    e = db.one("SELECT * FROM engagements WHERE id=?", (eid,))
    if not e or (user["role"] != "admin" and e["user_id"] != user["id"]):
        raise HTTPException(404, "Not found")
    return FileResponse(engagements.LETTER_DIR / e["letter_name"], filename=f"engagement{eid}_{e['letter_name']}")


@app.get("/api/scans/{scan_id}/correlation")
def get_correlation(scan_id: int, user=Depends(auth.current_user)):
    _scan_or_404(scan_id, user)
    return db.rows("SELECT * FROM correlations WHERE scan_id=? ORDER BY kind, id", (scan_id,))


# ---------------- Scans ----------------
def _quota(user: dict) -> None:
    """Per-user scan quota (normal users only). Every scan is stored with its user_id, so counting is one query."""
    if user["role"] == "admin":
        return
    for limit, days, label in ((SCANS_PER_DAY, 1, "today"), (SCANS_PER_WEEK, 7, "this week")):
        if limit:
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - days * 86400))
            used = db.one("SELECT COUNT(*) AS n FROM scans WHERE user_id=? AND started_at > ?", (user["id"], since))["n"]
            if used >= limit:
                raise HTTPException(429, f"You used your {limit} scans {label}. Please try again later.")


MAX_RUNNING = 10          # scans running at the same time, all users together


def _rate_limit(user_id: int, mode: str = "passive") -> None:
    now = time.time()
    running = db.rows("SELECT mode FROM scans WHERE status!='done' AND started_at > ?",
                      (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 1800)),))
    if len(running) >= MAX_RUNNING:
        raise HTTPException(429, "The server is busy with other scans. Try again in a minute.")
    if mode == "active" and any(r["mode"] == "active" for r in running):
        raise HTTPException(429, "Another active scan is running. Only one runs at a time. Try again later.")
    recent = [t for t in _scan_times.get(user_id, []) if now - t < 3600]
    if len(recent) >= 30:
        raise HTTPException(429, "Scan limit reached (30 per hour).")
    if db.one("SELECT id FROM scans WHERE user_id=? AND status NOT IN ('done') AND started_at > ?",
              (user_id, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 1800)))):
        raise HTTPException(429, "You already have a scan running. Wait for it to finish.")
    _scan_times[user_id] = recent + [now]


@app.post("/api/scans")
def create_scan(s: ScanIn, user=Depends(auth.current_user)):
    if "@" in (s.domain or ""):        # Domain box got an email: the email check is a separate mode
        raise HTTPException(400, "This looks like an email. Choose Email to check an email address.")
    auth.limit(f"scan-ask:{user['id']}", 120, 3600, "Too many scan requests. Try again later.")
    d = scope.normalize(s.domain)
    mode = "active" if s.mode == "active" else "passive"
    program = bounty.for_user(d, user["role"] == "admin")     # read once, so the scan uses what was checked
    allowed, reason = scope.check(d, mode, user["id"])
    if not allowed:
        raise HTTPException(403, {"blocked": True, "domain": d, "mode": mode, "reason": reason})
    emails = [x.strip().lower() for x in s.emails if x.strip()]
    if emails and not scope.may_see_email_details(d, user["id"]):
        raise HTTPException(400, "Emails are checked with a domain only after you prove the domain is yours. "
                                 "Remove them, or use Email mode for one address.")
    _quota(user)
    _rate_limit(user["id"], mode)
    sid = db.execute("INSERT INTO scans(user_id, domain, mode, status, started_at) VALUES (?,?,?,?,?)",
                     (user["id"], d, mode, "queued", db.now()))
    # Privacy (TC-03): only emails that belong to the domain being scanned (see the ownership rule above).
    emails = [x for x in emails if x.split("@")[-1] == d or x.split("@")[-1].endswith("." + d)][:20]
    threading.Thread(target=run_scan, args=(sid, d, mode, emails, True, program), daemon=True).start()
    return {"id": sid, "domain": d, "mode": mode, "scope": reason}


class EmailIn(BaseModel):
    email: str


EMAIL_OK = re.compile(r"^[a-z0-9._%+-]{1,64}@([a-z0-9-]+\.)+[a-z]{2,}$")


@app.post("/api/auth/my-email")
def set_my_email(e: EmailIn, user=Depends(auth.current_user)):
    """Privacy (TC-03): we do NOT let an account self-declare an email address. Letting anyone type
    any address as "theirs" would let them look up other people's breach data, which is exactly what
    this gate exists to prevent. Your own email is trusted only when it is verified by Google sign-in."""
    raise HTTPException(400, "To see full details for your own email, sign in with Google so it is verified. "
                             "For a demo, use j.doe@unseen.test.")


@app.post("/api/email-check")
def email_check(e: EmailIn, request: Request, user=Depends(auth.current_user)):
    """Check ONE email. Privacy rule (TC-03): full details (breach names, infostealer logs) only for your own
    Google-verified email, a lab address, or an address on a domain you proved is yours. For any other address
    the answer is only the number of known breaches."""
    email = e.email.strip().lower()
    if "@" not in email:               # Email box got a domain: use Domain mode for that
        raise HTTPException(400, "This looks like a domain. Choose Domain to scan a domain.")
    if not EMAIL_OK.match(email):
        raise HTTPException(400, "Enter a valid email address.")
    dom = email.split("@", 1)[1]
    own = bool(user.get("email") and user.get("google_sub") and email == user["email"].lower())
    details = own or scope.may_see_email_details(dom, user["id"])
    _quota(user)
    _rate_limit(user["id"])
    if not details:                    # so the box cannot be used to test lists of addresses (admin included)
        wait = "Too many email checks. Try again later."
        auth.limit(f"email-hour:{user['id']}", 10, 3600, wait)
        auth.limit(f"email-day:{user['id']}", 20, 86400, wait)
        auth.limit(f"email-net:{_ip(request)}", 60, 86400, wait)
    scope.log(dom, "email", "ALLOWED", "Own verified Google email." if own else
              "Lab address, or this user proved the domain is theirs." if details else
              "Address not proven to be this user's: breach count only.", user["id"])
    sid = db.execute("INSERT INTO scans(user_id, domain, mode, status, started_at) VALUES (?,?,?,?,?)",
                     (user["id"], dom, "email", "queued", db.now()))
    threading.Thread(target=run_scan, args=(sid, dom, "email", [email], details), daemon=True).start()
    return {"id": sid, "domain": dom, "mode": "email"}


@app.get("/api/scans")
def list_scans(user=Depends(auth.current_user)):
    # The admin sees every domain scan, but not other people's email checks (TC-03).
    where, params = ("WHERE (mode!='email' OR user_id=?)" if user["role"] == "admin" else "WHERE user_id=?"), (user["id"],)
    scans = db.rows(f"SELECT id, domain, mode, status, started_at, finished_at, score, summary FROM scans {where} "
                    "ORDER BY id DESC", params)
    for s in scans:                       # some sources did not answer: the list must not look like a clean result
        s["incomplete"] = bool((json.loads(s.pop("summary") or "{}").get("risk") or {}).get("missing"))
    return scans


def _scan_or_404(scan_id: int, user: dict) -> dict:
    s = db.one("SELECT * FROM scans WHERE id=?", (scan_id,))
    # Users see only their scans. The admin sees all domain scans, but not other people's email checks (TC-03).
    if not s or (s["user_id"] != user["id"] and (user["role"] != "admin" or s["mode"] == "email")):
        raise HTTPException(404, "Scan not found")
    return s


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, user=Depends(auth.current_user)):
    s = _scan_or_404(scan_id, user)
    findings = db.rows("SELECT * FROM findings WHERE scan_id=? ORDER BY score DESC, id", (scan_id,))
    for f in findings:
        f["band"] = risk.finding_band(f["score"])
        f["playbook"] = remediation.for_category(f["category"])
        f["plain"] = plain.explain(f)
        f["counts"] = risk.gives_points(f)           # False = shown, but it adds no points
    s["summary"] = json.loads(s["summary"] or "{}")
    s["findings"] = findings
    s["risk"] = risk.for_scan(scan_id, findings)
    s["points"] = [{"title": plain.explain(row["finding"])["title"], "band": row["band"], "points": row["points"]}
                   for row in risk.breakdown(findings)]                     # how the score adds up
    s["missing"] = plain.missing(s["risk"]["missing"])
    s["heatmap"] = risk.heatmap(findings)
    prev = diff.previous_scan(s)
    s["previous_scan"] = prev["id"] if prev else None
    return s


@app.get("/api/scans/{scan_id}/queries")
def get_queries(scan_id: int, user=Depends(auth.current_user)):
    _scan_or_404(scan_id, user)
    return db.rows("SELECT * FROM queries WHERE scan_id=? ORDER BY id", (scan_id,))


@app.get("/api/scans/{scan_id}/diff")
def get_diff(scan_id: int, against: int | None = None, user=Depends(auth.current_user)):
    s = _scan_or_404(scan_id, user)
    if against is None:
        prev = diff.previous_scan(s)
        if not prev:
            return {"message": "No earlier finished scan of this domain to compare with."}
        against = prev["id"]
    _scan_or_404(against, user)
    return diff.compare(against, scan_id)


@app.get("/api/scans/{scan_id}/report.html")
def get_report(scan_id: int, user=Depends(auth.current_user)):
    _scan_or_404(scan_id, user)
    body = report.build_html(scan_id)
    return HTMLResponse(body, headers={"X-SHA256": sha256(body)})


@app.get("/api/scans/{scan_id}/evidence.zip")
def get_zip(scan_id: int, user=Depends(auth.current_user)):
    s = _scan_or_404(scan_id, user)
    data = report.build_zip(scan_id)
    return Response(data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="unseen_scan{scan_id}_{s["domain"]}.zip"',
        "X-SHA256": sha256(data)})


ALLOWED_UPLOADS = {".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".jpg", ".jpeg", ".png"}


@app.post("/api/scans/{scan_id}/metadata")
def upload_metadata(scan_id: int, file: UploadFile = File(...), user=Depends(auth.current_user)):
    """Inspect metadata of a document the organisation gave us (never downloaded from the target)."""
    s = _scan_or_404(scan_id, user)
    auth.limit(f"upload:{user['id']}", 20, 3600, "Too many files. Try again in an hour.")
    name = Path(file.filename or "upload.bin").name            # strips any path (no path traversal)
    if Path(name).suffix.lower() not in ALLOWED_UPLOADS:
        raise HTTPException(400, "Only office documents, PDF and images are accepted.")
    data = file.file.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(413, "Max 10 MB")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / name
        p.write_bytes(data)
        metadata_for_file(ScanContext(scan_id, s["domain"]), p, f"upload/{name}")   # file deleted after
    findings = db.rows("SELECT * FROM findings WHERE scan_id=?", (scan_id,))
    r = risk.for_scan(scan_id, findings)
    db.execute("UPDATE scans SET score=? WHERE id=?", (r["score"] if r["graded"] else None, scan_id))
    return {"ok": True, "sha256": sha256(data)}


# ---------------- Frontend (built React app) ----------------
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        return FileResponse(FRONTEND_DIST / "index.html")
