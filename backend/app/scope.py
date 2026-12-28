"""Scope Gate (TC-02). Decides what may be collected for a domain, and logs every decision.

PASSIVE (third-party sources, no traffic to the target) is allowed when the domain has
   a) a written authorisation recorded by the admin, for the admins (e.g. a client's domain), or
      THIS user's own request, approved by the admin (access_requests.py), or
   b) ownership proven by this user (DNS TXT / .well-known file), or
   c) it is a team mock/lab domain, or
   d) it is the main domain of a public bug bounty programme in fixtures/bounty_programs.json (bounty.py).
ACTIVE (Nmap / Nuclei, non-destructive) is allowed ONLY when
   a) the domain is the lab target (unseen.test) AND resolves to a private/loopback IP, or
   c) THIS user has an APPROVED authorised engagement (signed letter, reviewed by another admin)
      for the domain and the current time is inside its window, or
   b) THIS user has proven ownership of the domain in the last 30 days AND the proof is still live
      (re-checked right before the scan), or
   d) the domain is a bug bounty programme: then ONLY its in-scope 'active_host' is tested, with the light
      profile and the programme's rate limit (bounty.py).
A written authorisation alone never unlocks active scanning.
On the public server (UNSEEN_ALLOW_VERIFIED_ACTIVE=approved) b), c) and d) are replaced by one stricter rule:
the admin approved the domain for active AND this user has proven it is theirs (see _approved_active).
The one exception there is for the ADMIN only: the exact in-scope host of a programme whose policy allows automated
tools ("server_active"), or of a site the admin added with its policy or permission. Normal users stay passive.
"""
import ipaddress
import re
import socket

from . import access_requests, bounty, db, engagements, ownership
from .config import ALLOW_VERIFIED_ACTIVE, APPROVED_ACTIVE, LAB_TARGETS, MOCK_DOMAINS

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,63}$")


def normalize(domain: str) -> str:
    d = (domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    if d.startswith("www."):
        d = d[4:]
    return d


def is_valid(domain: str) -> bool:
    return bool(DOMAIN_RE.match(domain))


def _is_admin(user_id: int | None) -> bool:
    return db.one("SELECT id FROM users WHERE id=? AND role='admin'", (user_id,)) is not None


def has_written_authorisation(domain: str, user_id: int | None) -> bool:
    """Recorded by an admin, so it covers admins. A normal user needs their own approved request."""
    return (_is_admin(user_id)
            and db.one("SELECT id FROM authorizations WHERE domain=?", (domain,)) is not None)


def may_see_email_details(domain: str, user_id: int) -> bool:
    """Privacy (TC-03): breach names and infostealer results are shown only for addresses on a lab domain or on a
    domain this user PROVED is theirs. An approval or a bug bounty policy covers the company's systems, not its
    employees' breach data, and the admin gets no exception."""
    return domain in MOCK_DOMAINS or ownership.is_verified(user_id, domain)


def log(domain: str, action: str, decision: str, reason: str, user_id: int | None = None) -> None:
    domain, reason = domain[:253], reason[:1000]           # user input: a domain name is at most 253 characters
    db.execute("INSERT INTO scope_log(ts, domain, action, decision, reason, user_id) VALUES (?,?,?,?,?,?)",
               (db.now(), domain, action, decision, reason, user_id))


def lab_resolves_privately(domain: str) -> bool:
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(domain, None)}
    except OSError:
        return False
    return bool(ips) and all(ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback
                             for ip in ips)


def resolves_publicly(domain: str) -> bool:
    """All addresses are public, so a user's domain cannot point our scanner at our own internal network."""
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(domain, None)}
    except OSError:
        return False
    return bool(ips) and all(ipaddress.ip_address(ip).is_global for ip in ips)


def _program_active(program: dict) -> tuple[bool, str]:
    """A programme (or a site the admin added): only its in-scope host, never one of our own internal addresses."""
    host = program["active_host"]
    if not bounty.in_scope(program, host):
        return False, f"{host} is not an in-scope asset of the {program['name']} programme; active refused."
    if (APPROVED_ACTIVE or program.get("added")) and not resolves_publicly(host):
        return False, f"'{host}' does not point to a public address. Active checks refused."
    kind = "Site added by the admin" if program.get("added") else "Public bug bounty programme"
    return True, (f"{kind} {program['name']} ({bounty.policy_url(program)}): active checks "
                  f"only on in-scope host {host}, light profile, max {round(program['max_rps'] * 60)} requests per "
                  "minute, researcher headers on every request.")


def _approved_active(domain: str, user_id: int | None, owned: bool) -> tuple[bool, str]:
    """Public server rule: the admin's approval is not the owner's consent, so BOTH are needed."""
    program = bounty.for_user(domain, _is_admin(user_id))
    if program:
        if not _is_admin(user_id):
            return False, "Bug bounty domains are passive only on this server."
        if not program.get("server_active"):
            return False, (f"The {program['name']} policy does not clearly allow automated scans, "
                           "so it is passive only on this server.")
        return _program_active(program)
    request = access_requests.approved(user_id, domain)
    if not _is_admin(user_id) and not (request and request["active"]):
        return False, f"The admin approved '{domain}' for passive scans only."
    if not owned:
        return False, (f"Active is waiting for domain verification: prove that '{domain}' is yours "
                       "(DNS record or file, see the Requests page). Passive scans work now.")
    live = ownership.check(user_id, domain, reason="re-check before active scan")
    if not live["verified"]:
        return False, "The ownership proof is no longer there (live re-check failed). Active checks refused."
    if not resolves_publicly(domain):
        return False, f"'{domain}' does not point to a public address. Active checks refused."
    by = f"request #{request['id']} approved for active by admin id {request['reviewed_by']}" if request else "admin"
    return True, f"Ownership re-verified live via {live['method']}; {by}; light, rate-limited active checks allowed."


def check(domain: str, mode: str, user_id: int | None = None) -> tuple[bool, str]:
    """Return (allowed, reason) and record the decision."""
    if not is_valid(domain):
        log(domain or "(empty)", mode, "BLOCKED", "Invalid domain name.", user_id)
        return False, "Invalid domain name."

    owned = ownership.is_verified(user_id, domain)
    engagement = engagements.active_window(user_id, domain)
    program = bounty.for_user(domain, _is_admin(user_id))
    approved = (has_written_authorisation(domain, user_id) or access_requests.is_approved(user_id, domain)
                or domain in MOCK_DOMAINS or owned or engagement is not None or program is not None)
    if not approved:
        reason = (f"'{domain}' is not on the approved list yet, so it was not scanned. It needs written "
                  "authorisation from the admin, or proof that you own it. To try a scan now, use unseen.test.")
        log(domain, mode, "BLOCKED", reason, user_id)
        return False, reason

    if mode == "active":
        if domain in LAB_TARGETS:
            if not lab_resolves_privately(domain):
                reason = f"{domain} does not resolve to a private/loopback lab address; active refused."
                log(domain, mode, "BLOCKED", reason, user_id)
                return False, reason
            reason = "Lab target inside isolated lab; non-destructive active checks allowed."
        elif APPROVED_ACTIVE:
            allowed, reason = _approved_active(domain, user_id, owned)
            if not allowed:
                log(domain, mode, "BLOCKED", reason, user_id)
                return False, reason
        elif not ALLOW_VERIFIED_ACTIVE:
            # Master switch (UNSEEN_ALLOW_VERIFIED_ACTIVE=false): the only host that can be actively scanned
            # is the isolated lab. Every real-world target (bug bounty, engagement, owned) is passive-only.
            reason = ("Active checks outside the isolated lab are turned off on this server "
                      "(UNSEEN_ALLOW_VERIFIED_ACTIVE=false). Only the lab target can be actively scanned; "
                      "everything else is passive-only.")
            log(domain, mode, "BLOCKED", reason, user_id)
            return False, reason
        elif program:
            allowed, reason = _program_active(program)
            if not allowed:
                log(domain, mode, "BLOCKED", reason, user_id)
                return False, reason
        elif engagement:
            reason = (f"Authorised engagement #{engagement['id']} approved (letter sha256 "
                      f"{engagement['letter_sha256'][:16]}...), window {engagement['starts_at']} to "
                      f"{engagement['ends_at']}; non-destructive active checks allowed.")
        elif owned:
            # Re-check the proof LIVE right before an active scan: if the TXT record / file was removed,
            # active access is withdrawn immediately.
            live = ownership.check(user_id, domain, reason="re-check before active scan")
            if not live["verified"]:
                reason = "Ownership proof no longer found (live re-check failed). Active checks refused."
                log(domain, mode, "BLOCKED", reason, user_id)
                return False, reason
            reason = f"Ownership re-verified live via {live['method']}; non-destructive active checks allowed."
        else:
            reason = ("Active checks need proven ownership, an approved authorised engagement inside its time "
                      "window, or the lab target. "
                      "Written authorisation alone allows passive collection only.")
            log(domain, mode, "BLOCKED", reason, user_id)
            return False, reason
    else:
        reason = ("Ownership verified; passive collection." if owned else
                  f"{'Site added by the admin' if program.get('added') else 'Public bug bounty programme'} "
                  f"{program['name']} ({bounty.policy_url(program)}); passive collection."
                  if program else "Approved domain; passive collection only.")
    log(domain, mode, "ALLOWED", reason, user_id)
    return True, reason
