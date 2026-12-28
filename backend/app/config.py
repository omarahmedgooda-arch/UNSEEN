"""All settings in one place. Change with environment variables."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # backend/


def _load_env_file() -> None:
    """Read KEY=value lines from UNSEEN/.env (simple parser, no extra package). Real env vars win."""
    for path in (BASE_DIR.parent / ".env", BASE_DIR / ".env"):
        if path.exists():
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# Load .env FIRST, before any os.getenv below, so every setting (not just the API keys) honours .env.
_load_env_file()

DATA_DIR = Path(os.getenv("UNSEEN_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "unseen.db"

# Lab targets: the ONLY hosts where active checks (Nmap / Nuclei) are allowed.
LAB_TARGETS = [t.strip() for t in os.getenv("UNSEEN_LAB_TARGETS", "unseen.test").split(",") if t.strip()]

# Active checks on real domains whose ownership the user has proven (DNS TXT / .well-known file).
#   true     = allowed for proven owners, approved engagements and in-scope bug bounty hosts
#   approved = only when the admin approved the domain for active AND the user proved it is theirs (public server)
#   false    = lab target only
_ACTIVE_MODE = os.getenv("UNSEEN_ALLOW_VERIFIED_ACTIVE", "true").lower()
ALLOW_VERIFIED_ACTIVE = _ACTIVE_MODE == "true"
APPROVED_ACTIVE = _ACTIVE_MODE == "approved"

# Risk-scoring model. "realistic" (default) = each kind of problem counts once, with diminishing
# returns so no single finding maxes the grade, informational/unproven items down-weighted, coverage
# gaps excluded. Set UNSEEN_REALISTIC_SCORING=false to restore the formula of the first version
# (4 x worst finding + 1 per finding >= 10).
REALISTIC_SCORING = os.getenv("UNSEEN_REALISTIC_SCORING", "true").lower() == "true"

# Mock domains (answered from synthetic fixtures, no internet needed): see app/fixtures/mock_domains.json
MOCK_DOMAINS = ["unseen.test", "empty.test"]

# Folder with synthetic lab documents (for exiftool metadata on the lab target).
LAB_DOCS_DIR = Path(os.getenv("UNSEEN_LAB_DOCS", BASE_DIR.parent / "lab" / "site" / "docs"))

# Built React app (served by FastAPI so Windows users only need Python).
FRONTEND_DIST = Path(os.getenv("UNSEEN_FRONTEND_DIST", BASE_DIR.parent / "frontend" / "dist"))

# Nuclei template directory (bundled in the Docker image; empty = let Nuclei use its own default copy).
NUCLEI_TEMPLATES = os.getenv("UNSEEN_NUCLEI_TEMPLATES", "")

# Optional API keys. Every keyed source has a keyless fallback, so all of them may stay empty.
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
CENSYS_API_TOKEN = os.getenv("CENSYS_API_TOKEN", "")          # Censys Platform personal access token
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
HUNTER_API_KEY = os.getenv("HUNTER_API_KEY", "")


# Sign in with Google (optional). Create an OAuth client at console.cloud.google.com and put both values in .env.
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "")
PUBLIC_URL = os.getenv("UNSEEN_PUBLIC_URL", "http://localhost:8000").rstrip("/")
# true = anyone can sign up with Google (as a normal user); false = only people the admin adds.
OPEN_SIGNUP = os.getenv("UNSEEN_OPEN_SIGNUP", "true").lower() == "true"
# true = anyone can create a username + password account (always a normal user); false = only the admin adds them.
OPEN_REGISTER = os.getenv("UNSEEN_OPEN_REGISTER", "false").lower() == "true"
# true = Google is the only way to sign in. Username + password stops working once UNSEEN_ADMIN_EMAIL has signed in
# with Google (so the admin is never locked out), see auth.password_login_on().
GOOGLE_ONLY = os.getenv("UNSEEN_GOOGLE_ONLY", "false").lower() == "true"
# The Google-verified email that is always admin. Empty = the first account becomes the admin.
ADMIN_EMAIL = os.getenv("UNSEEN_ADMIN_EMAIL", "").strip().lower()

# Scan quota per normal user (admins have none). 0 = no limit. Example: UNSEEN_SCANS_PER_DAY=5
SCANS_PER_DAY = int(os.getenv("UNSEEN_SCANS_PER_DAY", "0") or 0)
SCANS_PER_WEEK = int(os.getenv("UNSEEN_SCANS_PER_WEEK", "0") or 0)


def keys_status() -> dict:
    """Which keys are configured (True/False only - the keys themselves are never returned or logged)."""
    return {"shodan": bool(SHODAN_API_KEY), "censys": bool(CENSYS_API_TOKEN),
            "virustotal": bool(VIRUSTOTAL_API_KEY), "hunter": bool(HUNTER_API_KEY)}


HTTP_TIMEOUT = float(os.getenv("UNSEEN_HTTP_TIMEOUT", "25"))
USER_AGENT = "UNSEEN-OSINT-beta/0.1 (passive academic research)"
MAX_STORED_BODY = 20000  # characters of each (redacted) response kept in the query log
