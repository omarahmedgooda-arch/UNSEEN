"""Runs one scan: the 5 collection features in order, then scoring (feature 6)."""
import json
import traceback

from . import bounty, config, correlate, db, risk
from .evidence import ScanContext
from .sources import attack_surface, darkweb, documents, email_exposure, lab, vulns


def run_scan(scan_id: int, domain: str, mode: str, emails: list[str], details: bool = True,
             program: dict | None = None) -> None:
    ctx = ScanContext(scan_id, domain)
    program = program or bounty.find(domain)  # the caller passes a site the admin added (bounty.for_user)
    if program and mode == "active":           # bug bounty: only the in-scope host, politely (see bounty.py)
        ctx.target, ctx.http_headers = program["active_host"], bounty.headers()
        ctx.delay, ctx.light, ctx.strict = bounty.delay(program), True, True
    elif mode == "active" and config.APPROVED_ACTIVE and domain not in config.LAB_TARGETS:
        ctx.delay, ctx.light = 0.2, True       # a user's own domain on the public server: light, max 5 requests/s
    summary = {}
    steps = [
        ("attack_surface", lambda: attack_surface.run(ctx)),
        ("email", lambda: email_exposure.run(ctx, emails)),
        ("vulns", lambda: vulns.run(ctx, summary.get("attack_surface", {}).get("hosts", {}))),
        ("documents", lambda: documents.run(ctx)),
        ("darkweb", lambda: darkweb.run(ctx)),
    ]
    if mode == "email":          # single email check: only the email sources, nothing about the domain
        check = email_exposure.run_single if details else email_exposure.run_count_only      # TC-03
        steps = [("email", lambda: check(ctx, emails[0]))]
    if mode == "active":
        steps.append(("lab", lambda: lab.run(ctx)))
        steps.append(("correlate", lambda: correlate.run(ctx, summary)))   # passive <-> active
    for name, fn in steps:
        db.execute("UPDATE scans SET status=? WHERE id=?", (f"running: {name}", scan_id))
        try:
            summary[name] = fn()
        except Exception as e:  # one broken source must not kill the whole scan
            ctx.log_query(name, name, "internal", "error", traceback.format_exc()[-2000:], str(e))
            summary[name] = {"error": str(e)}
    findings = db.rows("SELECT * FROM findings WHERE scan_id=?", (scan_id,))
    total = risk.for_scan(scan_id, findings)
    summary["risk"] = total
    redactions = db.one("SELECT COALESCE(SUM(redactions),0) AS n FROM queries WHERE scan_id=?", (scan_id,))["n"]
    summary["redactions"] = redactions
    db.execute("UPDATE scans SET status='done', finished_at=?, score=?, summary=? WHERE id=?",
               (db.now(), total["score"] if total["graded"] else None, json.dumps(summary, default=list), scan_id))
