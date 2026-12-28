"""Public bug bounty programmes (HackerOne) as authorised targets.

A public programme's policy is a written permission from the company: it says which assets may be
tested and how. The list is in fixtures/bounty_programs.json (programme, policy link, in-scope and
out-of-scope assets, rate limit). The Scope Gate (scope.py) uses it like this:
  * PASSIVE: allowed for the programme's main domain (third-party sources only, nothing is sent to it).
  * ACTIVE : allowed only on the programme's 'active_host', which must match an in-scope asset and no
             out-of-scope asset. Active checks then use the LIGHT profile: top-100 ports, no Nmap scripts,
             at or below the programme's requests-per-second, and every HTTP request carries the
             researcher headers so the company can identify the traffic.
On the public server active is for the admin only, and only for programmes marked "server_active" (their policy
text allows automated tools). The admin can also add a site there (add_site): the exact host, the policy link or
written permission, and the request limit. An added site works for admins only, with the same light profile.
"""
import fnmatch
import json
import re
from pathlib import Path

from . import db
from .config import USER_AGENT

DATA = json.loads((Path(__file__).parent / "fixtures" / "bounty_programs.json").read_text(encoding="utf-8"))
RESEARCHER = DATA["researcher"]
PROGRAMS = {p["domain"]: p for p in DATA["programs"]}
MIN_PER_MIN, MAX_PER_MIN = 20, 120      # request limits the admin can choose for an added site


def policy_url(p: dict) -> str:
    if p.get("added"):
        return p["policy"]
    return f"https://hackerone.com/{p['handle']}?type=team"


def find(domain: str) -> dict | None:
    """The programme whose main domain is `domain`, or None."""
    return PROGRAMS.get(domain)


def _from_row(r: dict) -> dict:
    """An added site in the same shape as a programme. Only the exact host the admin typed is in scope."""
    return {"name": r["host"], "domain": r["domain"], "active_host": r["host"], "in_scope": [r["host"]],
            "out_of_scope": [], "max_rps": round(r["max_per_min"] / 60, 3), "policy": r["policy"],
            "rule": f"Added by the admin on {r['created_at'][:10]}: max {r['max_per_min']} requests per minute.",
            "server_active": True, "added": True}


def for_user(domain: str, is_admin: bool) -> dict | None:
    """The programme for `domain`, plus the sites the admin added (visible to admins only)."""
    row = db.one("SELECT * FROM active_sites WHERE domain=?", (domain,)) if is_admin else None
    return find(domain) or (_from_row(row) if row else None)


def add_site(domain: str, host: str, policy: str, max_per_min: int, user_id: int) -> None:
    """Raise ValueError with a clear message if there is no real permission or limit behind the site."""
    if domain in PROGRAMS:
        raise ValueError(f"{domain} is already in the programme list" + (
            ". You can scan it now." if PROGRAMS[domain].get("server_active") else
            " as passive only, because its policy does not clearly allow automated scans."))
    if not re.fullmatch(r"https://[^\s<>\"']+\.[^\s<>\"']+", policy) and not (
            len(policy) >= 15 and " " in policy and "://" not in policy):
        raise ValueError("Add the link to the policy (https://...), or say who gave the written permission and when.")
    if not MIN_PER_MIN <= max_per_min <= MAX_PER_MIN:
        raise ValueError(f"Requests per minute must be between {MIN_PER_MIN} and {MAX_PER_MIN}.")
    db.execute("INSERT OR REPLACE INTO active_sites(domain, host, policy, max_per_min, added_by, created_at) "
               "VALUES (?,?,?,?,?,?)", (domain, host, policy, max_per_min, user_id, db.now()))


def remove_site(domain: str) -> None:
    db.execute("DELETE FROM active_sites WHERE domain=?", (domain,))


def _matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().replace("https://", "").replace("http://", "").rstrip("/")
    return host == pattern or fnmatch.fnmatch(host, pattern)


def in_scope(p: dict, host: str) -> bool:
    """True if `host` matches an in-scope asset and no out-of-scope asset (out-of-scope always wins)."""
    host = host.lower()
    if any(_matches(host, o) for o in p["out_of_scope"]):
        return False
    return any(_matches(host, i) for i in p["in_scope"])


def headers() -> dict:
    """Researcher identification sent with every active HTTP request (covers the formats programmes ask for)."""
    return {"User-Agent": f"{USER_AGENT} HackerOne/{RESEARCHER}",
            "X-HackerOne-Research": RESEARCHER,
            "X-Bug-Bounty": f"HackerOne-{RESEARCHER}"}


def delay(p: dict) -> float:
    """Seconds to wait between two requests so we stay under the programme's rate limit."""
    return 1.0 / max(float(p.get("max_rps", 1)), 0.1)


def public_list(is_admin: bool = False) -> list[dict]:
    added = [_from_row(r) for r in db.rows("SELECT * FROM active_sites ORDER BY id")] if is_admin else []
    return [{"name": p["name"], "domain": p["domain"], "active_host": p["active_host"], "policy": policy_url(p),
             "max_rps": p["max_rps"], "rule": p["rule"], "in_scope": p["in_scope"], "out_of_scope": p["out_of_scope"],
             "server_active": bool(p.get("server_active")), "added": bool(p.get("added"))}
            for p in added + DATA["programs"]]
