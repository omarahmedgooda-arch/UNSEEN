"""SQLite storage using the standard library only (easy to explain)."""
import json
import sqlite3
from datetime import datetime, timezone

from .config import DB_PATH, LAB_TARGETS, MOCK_DOMAINS

SCHEMA = """
CREATE TABLE IF NOT EXISTS authorizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    approved_by TEXT NOT NULL,
    reference TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scope_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    domain TEXT NOT NULL,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    token TEXT NOT NULL,
    method TEXT,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    UNIQUE(user_id, domain)
);
CREATE TABLE IF NOT EXISTS verification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    ts TEXT NOT NULL,
    reason TEXT NOT NULL,
    verified INTEGER NOT NULL,
    method TEXT,
    steps TEXT NOT NULL,
    sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    passive_key TEXT,
    active_key TEXT,
    result TEXT NOT NULL,
    note TEXT
);
CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    approver_name TEXT NOT NULL,
    approver_org TEXT,
    scope_note TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    letter_name TEXT NOT NULL,
    letter_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewed_by INTEGER,
    reviewed_at TEXT,
    review_note TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    reviewed_by INTEGER,
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS active_sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    host TEXT NOT NULL,
    policy TEXT NOT NULL,
    max_per_min INTEGER NOT NULL,
    added_by INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    domain TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    score INTEGER,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    feature TEXT NOT NULL,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    status TEXT NOT NULL,
    sha256_raw TEXT,
    sha256_stored TEXT,
    redactions INTEGER DEFAULT 0,
    body TEXT,
    note TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    feature TEXT NOT NULL,
    key TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    severity INTEGER NOT NULL,
    impact INTEGER NOT NULL,
    confidence REAL NOT NULL,
    score REAL NOT NULL,
    source TEXT,
    evidence_url TEXT,
    query_id INTEGER,
    recommendation TEXT,
    category TEXT,
    rationale TEXT
);
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        # Upgrade a database created by an older beta version (adds missing columns).
        for table, col in (("findings", "category TEXT"), ("findings", "rationale TEXT"), ("scans", "user_id INTEGER"),
                           ("users", "email TEXT"), ("users", "google_sub TEXT"),
                           ("users", "last_login TEXT"), ("scope_log", "user_id INTEGER")):
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # column already exists
        # The lab target is always approved (team-controlled mock domain).
        for lab in LAB_TARGETS:
            conn.execute(
                "INSERT OR IGNORE INTO authorizations(domain, approved_by, reference, note, created_at) "
                "VALUES (?,?,?,?,?)",
                (lab, "Team UNSEEN", "Lab scope approval",
                 "Team-controlled lab/mock domain. Active checks allowed.", now()),
            )
        for mock in MOCK_DOMAINS:
            conn.execute(
                "INSERT OR IGNORE INTO authorizations(domain, approved_by, reference, note, created_at) "
                "VALUES (?,?,?,?,?)",
                (mock, "Team UNSEEN", "Synthetic mock domain", "Fixture data only.", now()))


def rows(sql: str, params=()) -> list[dict]:
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def one(sql: str, params=()):
    with connect() as conn:
        r = conn.execute(sql, params).fetchone()
        return dict(r) if r else None


def execute(sql: str, params=()) -> int:
    with connect() as conn:
        cur = conn.execute(sql, params)
        return cur.lastrowid


def to_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)
