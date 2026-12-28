"""Feature 2 - Email Exposure: SPF/DMARC (DNS), Hudson Rock (infostealer counts), XposedOrNot (per email).
Only counts / breach names are kept. Personal addresses are redacted before storage."""
import json
from urllib.parse import quote

from .. import db
from ..evidence import sha256
from ..redact import mask_email
from .attack_surface import dns_lookup

FEATURE = "email"


def check_spf_dmarc(ctx):
    d = ctx.domain
    # Every registered domain has NS records. If DNS gives none, we cannot judge SPF/DMARC
    # (avoids a false "missing" finding when the resolver is unreachable).
    ns = dns_lookup(ctx, d, "NS")
    if not ns:
        ctx.add_finding(FEATURE, "SPF/DMARC not assessed (DNS gave no answer)" if ns == [] else "Source unavailable: DNS",
                        "No NS records returned; the domain may not exist or DNS was unreachable.",
                        1, 1, "low", "DNS", recommendation="Re-run when DNS is reachable.",
                        key=f"{FEATURE}:spfdmarc:inconclusive", category="gap")
        return {"spf": [], "dmarc": [], "assessed": False}
    txt, dtxt = dns_lookup(ctx, d, "TXT"), dns_lookup(ctx, f"_dmarc.{d}", "TXT")
    spf = [t for t in txt or [] if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dtxt or [] if t.lower().startswith("v=dmarc1")]
    if dtxt == [] and d.count(".") > 1:                       # a sub-site without its own DMARC uses the parent's
        dtxt = dns_lookup(ctx, "_dmarc." + d.split(".", 1)[1], "TXT")
        dmarc = [t for t in dtxt or [] if t.lower().startswith("v=dmarc1")]
    # "No answer" is not "missing": when DNS fails we say so and give no points.
    for name, answer in (("SPF", txt), ("DMARC", dtxt)):
        if answer is None:
            ctx.add_finding(FEATURE, "Source unavailable: DNS", f"DNS did not answer for the {name} record; coverage gap.",
                            1, 1, "low", "DNS", recommendation="Re-run when DNS is reachable.",
                            key=f"{FEATURE}:unavailable:dns:{name.lower()}", category="gap")
    if txt is None:
        pass
    elif not spf:
        ctx.add_finding(FEATURE, "SPF record missing", "No v=spf1 TXT record: anyone can spoof mail from "
                        "this domain more easily.", 3, 4, "high", "DNS",
                        recommendation="Publish an SPF record ending in -all.", key=f"{FEATURE}:spf:missing", category="spf",
                        why="No SPF: spoofing easier, severity 3; phishing in the company name, impact 4")
    elif "+all" in spf[0]:
        ctx.add_finding(FEATURE, "SPF allows all senders (+all)", spf[0], 4, 4, "high", "DNS",
                        recommendation="Replace +all with -all.", key=f"{FEATURE}:spf:plusall", category="spf", why="+all authorises every sender: severity 4")
    elif "?all" in spf[0] or "~all" in spf[0]:
        ctx.add_finding(FEATURE, "SPF soft policy (~all/?all)", spf[0], 2, 3, "high", "DNS",
                        recommendation="Move to -all after monitoring.", key=f"{FEATURE}:spf:soft", category="spf", why="Soft fail is not enforced: severity 2")
    else:
        ctx.add_finding(FEATURE, "SPF strict (-all)", spf[0], 1, 1, "high", "DNS",
                        recommendation="No action.", key=f"{FEATURE}:spf:ok", category="info")
    if dtxt is None:
        pass
    elif not dmarc:
        ctx.add_finding(FEATURE, "DMARC record missing", "No _dmarc TXT record; spoofed mail is not rejected.",
                        3, 4, "high", "DNS", recommendation="Publish DMARC, start p=none with rua, then "
                        "move to quarantine/reject.", key=f"{FEATURE}:dmarc:missing", category="dmarc",
                        why="No DMARC: receivers do not reject spoofed mail, severity 3, impact 4")
    else:
        pol = dmarc[0].lower().replace(" ", "")
        if "p=none" in pol:
            ctx.add_finding(FEATURE, "DMARC monitoring only (p=none)", dmarc[0], 2, 3, "high", "DNS",
                            recommendation="Move to p=quarantine then p=reject.", key=f"{FEATURE}:dmarc:none", category="dmarc", why="p=none only monitors: severity 2")
        else:
            ctx.add_finding(FEATURE, "DMARC enforced", dmarc[0], 1, 1, "high", "DNS",
                            recommendation="No action.", key=f"{FEATURE}:dmarc:ok", category="info")
    return {"spf": spf, "dmarc": dmarc, "assessed": txt is not None and dtxt is not None}


def check_hudson_rock(ctx):
    data, qid = ctx.fetch(FEATURE, "Hudson Rock (Cavalier)",
                          "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain",
                          fixture_key="hudsonrock", params={"domain": ctx.domain})
    if data is None:
        ctx.add_finding(FEATURE, "Source unavailable: Hudson Rock", "No answer; coverage gap.", 1, 1, "low",
                        "Hudson Rock", query_id=qid, key=f"{FEATURE}:unavailable:hudson", category="gap")
        return {}
    data = data or {}                      # 404 = Hudson Rock has no record of this domain
    emp, users = int(data.get("employees") or 0), int(data.get("users") or 0)
    tp = int(data.get("third_parties") or 0)
    summary = {"employees": emp, "users": users, "third_parties": tp, "total": data.get("total")}
    if emp:
        ctx.add_finding(FEATURE, f"Infostealer infections: {emp} employee device(s)",
                        "Hudson Rock reports corporate credentials of this domain in infostealer logs "
                        "(counts only; no credentials collected).", 5, 5, "medium", "Hudson Rock", query_id=qid,
                        recommendation="Force password resets + MFA for affected staff; check devices with EDR.",
                        key=f"{FEATURE}:hr:employees", category="infostealer",
                        why="Employee credentials stolen by malware: severity 5, impact 5 (corporate access)")
    if users:
        ctx.add_finding(FEATURE, f"Infostealer infections: {users} user/customer account(s)",
                        "Accounts on this domain's services seen in infostealer logs (counts only).",
                        3, 4, "medium", "Hudson Rock", query_id=qid,
                        recommendation="Monitor for account takeover; offer MFA to users.",
                        key=f"{FEATURE}:hr:users", category="infostealer",
                        why="Customer accounts in stealer logs: severity 3, impact 4")
    if tp:
        ctx.add_finding(FEATURE, f"Third-party services exposed in stealer logs: {tp}",
                        "Credentials for third-party services used by this domain appear in stealer logs.",
                        2, 3, "medium", "Hudson Rock", query_id=qid, key=f"{FEATURE}:hr:3p", category="infostealer")
    if not (emp or users or tp):
        ctx.no_evidence(FEATURE, "infostealer exposure", "Hudson Rock", qid)
    return summary


def check_emails(ctx, emails):
    """XposedOrNot breach check for emails the organisation supplied (per email)."""
    out = []
    for e in emails:
        e = e.strip().lower()
        if "@" not in e:
            continue
        local, _, dom = e.partition("@")
        shown = mask_email(local, dom)
        data, qid = ctx.fetch(FEATURE, "XposedOrNot", f"https://api.xposedornot.com/v1/check-email/{e}",
                              fixture_key=f"xon:{e}",
                              log_url=f"https://api.xposedornot.com/v1/check-email/{shown}")
        breaches = []
        if isinstance(data, dict) and data.get("breaches"):
            b = data["breaches"]
            breaches = b[0] if b and isinstance(b[0], list) else b
        out.append({"email": shown, "breaches": breaches})
        if breaches:
            ctx.add_finding(FEATURE, f"Address in {len(breaches)} known breach(es): {shown}",
                            "Breaches: " + ", ".join(map(str, breaches[:15])), 3, 3, "high", "XposedOrNot",
                            query_id=qid, recommendation="Reset password, enable MFA, user awareness.",
                            key=f"{FEATURE}:xon:{shown}:{len(breaches)}", category="breach_email",
                            why="Address and possibly password exposed in known breaches: severity 3, impact 3")
        elif data is not None:
            ctx.no_evidence(FEATURE, f"breaches for {shown}", "XposedOrNot", qid)
    return out


def check_hudson_email(ctx, email):
    """Hudson Rock: was this one address seen in infostealer logs? We keep only the number of infections and
    their dates. The raw answer (computer names, partial passwords) is NOT stored: only its SHA-256."""
    local, _, dom = email.partition("@")
    shown = mask_email(local, dom)
    url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
    if ctx.mock:
        data = ctx.fixtures.get(f"hr_email:{email}", {"stealers": []})
        raw, status = json.dumps(data), "200 (fixture)"
    else:
        try:
            r = ctx._get_with_retry(url, {"email": email}, None)
            raw, status = r.text, str(r.status_code)
            data = r.json() if r.status_code == 200 else None
        except Exception as e:  # noqa: BLE001
            data, raw, status = None, "", f"error: {type(e).__name__}"
    stealers = (data or {}).get("stealers") or []
    dates = sorted({str(s.get("date_compromised", ""))[:10] for s in stealers if isinstance(s, dict)} - {""})
    kept = json.dumps({"infections": len(stealers), "dates": dates})
    qid = db.execute(
        "INSERT INTO queries(scan_id, ts, feature, source, url, status, sha256_raw, sha256_stored, redactions, body, note) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ctx.scan_id, db.now(), FEATURE, "Hudson Rock (Cavalier)", f"{url}?email={shown}", status, sha256(raw), sha256(kept),
         1, kept, "Only the count and dates are kept; raw answer not stored (credential metadata)."))
    if data is None:
        ctx.add_finding(FEATURE, "Source unavailable: Hudson Rock", "No answer; coverage gap.", 1, 1, "low",
                        "Hudson Rock", query_id=qid, key=f"{FEATURE}:unavailable:hudson-email", category="gap")
    elif stealers:
        ctx.add_finding(FEATURE, f"Infostealer infection(s) for {shown}: {len(stealers)}",
                        "This address was seen in infostealer logs (dates: " + ", ".join(dates[:10]) + "). "
                        "Passwords saved on that device must be treated as stolen.", 5, 4, "medium", "Hudson Rock",
                        query_id=qid, key=f"{FEATURE}:hr-email:{shown}", category="infostealer",
                        recommendation="Clean or reinstall the infected device, then change every password saved in its "
                                       "browser and turn on MFA.",
                        why="Malware stole saved logins: severity 5; one person's accounts, impact 4")
    else:
        ctx.no_evidence(FEATURE, f"infostealer logs for {shown}", "Hudson Rock", qid)
    return {"infections": len(stealers), "dates": dates}


COUNT_ONLY = "XposedOrNot (count only)"
WHY_HIDDEN = ("Details are hidden because this address is not proven to be yours. To see them, sign in with Google "
              "using this address, or prove that you own its domain.")


def run_count_only(ctx, email) -> dict:
    """An address that is not proven to belong to the user: only HOW MANY known breaches it is in.
    The breach names are dropped here, before anything is stored (not even a hash of the full answer, because a
    hash could confirm a guess). Hudson Rock (infostealer logs) is never asked about such an address."""
    local, _, dom = email.partition("@")
    shown = mask_email(local, dom)
    url = "https://api.xposedornot.com/v1/check-email/"
    count = None                                                # None = the source did not answer
    try:
        r = ctx._get_with_retry(url + quote(email, safe="@"), None, None)
        status = str(r.status_code)
        if r.status_code == 404:                                # 404 = not in any known breach
            count = 0
        elif r.status_code == 200:
            b = r.json().get("breaches") or []
            count = len(b[0] if b and isinstance(b[0], list) else b)
    except Exception as e:  # noqa: BLE001  (only the error type: the message could contain the address)
        status = f"error: {type(e).__name__}"
    kept = json.dumps({"breaches": count})
    qid = db.execute(
        "INSERT INTO queries(scan_id, ts, feature, source, url, status, sha256_raw, sha256_stored, redactions, body, note) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ctx.scan_id, db.now(), FEATURE, COUNT_ONLY, url + shown, status, "not kept (privacy)", sha256(kept),
         1, kept, "Address not proven to be the user's: only the number of breaches is kept."))
    if count is None:
        ctx.add_finding(FEATURE, "Source unavailable: XposedOrNot", "No answer; coverage gap.", 1, 1, "low",
                        "XposedOrNot", query_id=qid, key=f"{FEATURE}:unavailable:xon", category="gap")
    elif count:
        ctx.add_finding(FEATURE, f"Found in {count} known breach{'es' if count > 1 else ''}: {shown}", WHY_HIDDEN,
                        3, 3, "high", "XposedOrNot", query_id=qid, key=f"{FEATURE}:count:{count}",
                        recommendation="Change the password everywhere it was reused and turn on MFA.",
                        category="breach_email", why="Address exposed in known breaches: severity 3, impact 3")
    else:
        ctx.no_evidence(FEATURE, f"breaches for {shown}", "XposedOrNot", qid)
    return {"count_only": True, "breaches": count, "why_hidden": WHY_HIDDEN}


def run_single(ctx, email) -> dict:
    """Email check with full details (breaches + infostealer): only for an address the user proved is theirs."""
    return {"emails": check_emails(ctx, [email]), "hudson_rock_email": check_hudson_email(ctx, email.strip().lower())}


def run(ctx, emails=None) -> dict:
    return {"policy": check_spf_dmarc(ctx), "hudson_rock": check_hudson_rock(ctx),
            "emails": check_emails(ctx, emails or [])}
