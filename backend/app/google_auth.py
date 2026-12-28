"""Sign in with Google (OAuth 2.0 authorization-code flow). Simple version, every step explained:

1. /api/auth/google/start  -> make a random `state`, keep it in a short-lived cookie, send the browser to Google.
2. Google asks the user to pick an account, then sends the browser back to
   /api/auth/google/callback?code=...&state=...
3. We check `state` equals our cookie (stops login CSRF), swap the one-time `code` for an access token
   (server-to-server, using the client secret), and ask Google who the user is (email + email_verified).
4. Access rule: the admin is the verified Google email in UNSEEN_ADMIN_EMAIL (if that is empty: the very first
   person to sign in). Anyone else with a verified Google email gets a normal "user" account (sign-up), unless
   UNSEEN_OPEN_SIGNUP=false, in which case only emails the admin added under Settings > Team can sign in.
5. We create our normal UNSEEN session cookie (same as password login).
The Google tokens are not stored.
"""
import hmac
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import HTTPException

from . import auth, db
from .config import ADMIN_EMAIL, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, OPEN_SIGNUP, PUBLIC_URL

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
STATE_COOKIE = "unseen_oauth_state"
REDIRECT_URI = f"{PUBLIC_URL}/api/auth/google/callback"


def enabled() -> bool:
    return bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)


def start_url() -> tuple[str, str]:
    if not enabled():
        raise HTTPException(400, "Google sign-in is not set up (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in .env).")
    state = secrets.token_urlsafe(24)
    q = {"client_id": GOOGLE_CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
         "scope": "openid email profile", "state": state, "prompt": "select_account"}
    return f"{AUTH_URL}?{urlencode(q)}", state


def finish(code: str, state: str, cookie_state: str | None) -> int:
    """Return the UNSEEN user id for this Google account, or raise HTTPException."""
    if not cookie_state or not hmac.compare_digest(state, cookie_state):
        raise HTTPException(400, "Sign-in expired or was started elsewhere. Please try again.")
    with httpx.Client(timeout=15) as c:
        t = c.post(TOKEN_URL, data={"code": code, "client_id": GOOGLE_CLIENT_ID,
                                    "client_secret": GOOGLE_CLIENT_SECRET,
                                    "redirect_uri": REDIRECT_URI, "grant_type": "authorization_code"})
        if t.status_code != 200:
            raise HTTPException(400, "Google refused the sign-in code. Please try again.")
        info = c.get(USERINFO_URL, headers={"Authorization": f"Bearer {t.json()['access_token']}"}).json()
    email, sub = (info.get("email") or "").lower(), info.get("sub")
    if not sub or not email or not info.get("email_verified"):
        raise HTTPException(403, "Your Google email is not verified.")
    return user_for(email, sub)


def user_for(email: str, sub: str) -> int:
    # 1. The same Google account as before. The Google id (sub) never changes, an email address can.
    # 2. A teammate the admin invited by email: linked once, only if the account has no password and no Google id yet.
    # Any other account with this email is never taken over.
    u = (db.one("SELECT id FROM users WHERE google_sub=?", (sub,))
         or db.one("SELECT id FROM users WHERE lower(email)=? AND google_sub IS NULL AND pw_hash=''", (email,)))
    if not u and db.one("SELECT id FROM users WHERE lower(email)=? OR lower(username)=?", (email, email)):
        raise HTTPException(403, "This email already belongs to another account. Ask the admin.")
    is_admin = email == ADMIN_EMAIL if ADMIN_EMAIL else db.one("SELECT id FROM users LIMIT 1") is None
    if u:
        db.execute("UPDATE users SET google_sub=?, email=?, last_login=? WHERE id=?", (sub, email, db.now(), u["id"]))
        if is_admin:
            db.execute("UPDATE users SET role='admin' WHERE id=?", (u["id"],))
        return u["id"]
    if not is_admin and not OPEN_SIGNUP:
        raise HTTPException(403, f"{email} is not on this UNSEEN team. Ask the admin to add you.")
    # Everyone except the admin signs up as a normal user (sees only their own scans).
    return db.execute("INSERT INTO users(username, pw_salt, pw_hash, role, created_at, email, google_sub, last_login) "
                      "VALUES (?,?,?,?,?,?,?,?)", (email, "", "", "admin" if is_admin else "user", db.now(), email, sub, db.now()))


def invite(email: str) -> dict:
    """Admin adds a teammate by Google email (no password)."""
    email = email.strip().lower()
    if "@" not in email or len(email) > 120:
        raise HTTPException(400, "Enter a valid email.")
    if db.one("SELECT id FROM users WHERE lower(email)=? OR lower(username)=?", (email, email)):
        raise HTTPException(409, "Already on the team.")
    uid = db.execute("INSERT INTO users(username, pw_salt, pw_hash, role, created_at, email) VALUES (?,?,?,?,?,?)",
                     (email, "", "", "user", db.now(), email))
    return {"id": uid, "email": email}
