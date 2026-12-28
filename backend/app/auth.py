"""Accounts and sessions (security).

* Passwords: PBKDF2-HMAC-SHA256, 200,000 iterations, random 16-byte salt (never stored in plain text).
* Sessions: random token in an HttpOnly + SameSite=Strict cookie; only its SHA-256 is stored in the DB.
* CSRF: every state-changing request must carry the header  X-Requested-With: unseen
  (a normal cross-site form or link cannot add custom headers).
* Brute force: 5 failed logins from one IP -> locked for 10 minutes.
* The first account created becomes the admin (can record written authorisations).
"""
import hashlib
import hmac
import secrets
import time

from fastapi import HTTPException, Request

from . import config, db

COOKIE = "unseen_session"
RESERVED_NAMES = {"admin", "administrator", "root", "support", "system", "unseen"}   # no fake "admin" accounts
SESSION_HOURS = 12
ITERATIONS = 200_000
_failed: dict[str, list[float]] = {}


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return salt, h


def google_only() -> bool:
    """Google is the only way to create an account (UNSEEN_GOOGLE_ONLY=true and the Google keys are set)."""
    return config.GOOGLE_ONLY and bool(config.GOOGLE_CLIENT_ID and config.GOOGLE_CLIENT_SECRET)


def password_login_on() -> bool:
    """With google_only, passwords stop working as soon as the admin has really signed in with Google, not before.
    Way back in from the server: python3 deploy/set_google.py --allow-passwords"""
    return not (google_only() and db.one("SELECT id FROM users WHERE role='admin' AND google_sub IS NOT NULL "
                                         "AND lower(email)=?", (config.ADMIN_EMAIL,)))


_calls: dict[str, list[float]] = {}


def limit(key: str, times: int, seconds: int, message: str) -> None:
    """Simple in-memory rate limit: at most `times` calls per `seconds` for one key (for example one IP)."""
    now = time.time()
    if len(_calls) > 5000:                       # forget old keys so the memory cannot grow forever
        for k in [k for k, v in _calls.items() if not v or now - v[-1] > 86400]:
            del _calls[k]
    recent = [t for t in _calls.get(key, []) if now - t < seconds]
    if len(recent) >= times:
        raise HTTPException(429, message)
    _calls[key] = recent + [now]


def register(username: str, password: str) -> dict:
    username = username.strip().lower()
    if not (3 <= len(username) <= 40) or not username.replace("_", "").replace(".", "").isalnum():
        raise HTTPException(400, "Username: 3-40 letters/digits.")
    if len(password) < 10:
        raise HTTPException(400, "Password must be at least 10 characters.")
    if db.one("SELECT id FROM users WHERE username=?", (username,)):
        raise HTTPException(409, "Username already exists.")
    role = "admin" if not db.one("SELECT id FROM users LIMIT 1") else "user"
    salt, h = hash_password(password)
    uid = db.execute("INSERT INTO users(username, pw_salt, pw_hash, role, created_at) VALUES (?,?,?,?,?)",
                     (username, salt, h, role, db.now()))
    return {"id": uid, "username": username, "role": role}


def login(username: str, password: str, ip: str) -> str:
    if not password_login_on():
        raise HTTPException(403, "Sign in with Google.")
    now = time.time()
    recent = [t for t in _failed.get(ip, []) if now - t < 600]
    if len(recent) >= 5:
        raise HTTPException(429, "Too many failed logins. Try again in 10 minutes.")
    u = db.one("SELECT * FROM users WHERE username=?", (username.strip().lower(),))
    ok = False
    if u:
        _, h = hash_password(password, u["pw_salt"])
        ok = hmac.compare_digest(h, u["pw_hash"])       # constant-time compare
    if not ok:
        _failed[ip] = recent + [now]
        raise HTTPException(401, "Wrong username or password.")
    _failed.pop(ip, None)
    return create_session(u["id"])


def create_session(user_id: int) -> str:
    """Random token for the cookie; only its SHA-256 goes into the database."""
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions(token_hash, user_id, expires_at) VALUES (?,?,?)",
               (hashlib.sha256(token.encode()).hexdigest(), user_id, time.time() + SESSION_HOURS * 3600))
    db.execute("UPDATE users SET last_login=? WHERE id=?", (db.now(), user_id))
    return token


def logout(token: str | None) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))


def current_user(request: Request) -> dict:
    """FastAPI dependency: returns the logged-in user or raises 401."""
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "Login required.")
    s = db.one("SELECT * FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
    if not s or s["expires_at"] < time.time():
        raise HTTPException(401, "Session expired. Please log in again.")
    u = db.one("SELECT id, username, role, email, google_sub FROM users WHERE id=?", (s["user_id"],))
    if not u:
        raise HTTPException(401, "Login required.")
    if u["role"] == "blocked":
        raise HTTPException(401, "This account is blocked.")
    if not u["google_sub"] and not password_login_on():      # an old password session ends too
        raise HTTPException(401, "Sign in with Google.")
    return u


def require_admin(user: dict) -> None:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin only.")
