"""Passive <-> Active correlation ("connect the dots"). Runs after the active checks.

For the scanned host it compares what third parties SAY (passive) with what we SEE (active):
  * port in Shodan/Censys AND open in Nmap  -> CONFIRMED: passive finding confidence -> high (1.0), score recomputed,
                                              duplicate Nmap finding merged into it.
  * port open in Nmap but in no passive source -> NEW (active only): the internet scanners have not indexed it yet.
  * port in Shodan/Censys but NOT open in Nmap -> NOT CONFIRMED: confidence -> low (0.5); maybe closed since indexing
                                                 or filtered for our source IP.
  * CVE from passive banner AND matched by a Nuclei template -> CONFIRMED exploitable, confidence -> high.
  * CVE matched only by Nuclei -> NEW (active only).
Every decision is stored in the correlations table and shown in the app and the report.
"""
from . import db

PORT_KEY = "attack_surface:port:"


def _update(scan_id, key, confidence, note):
    f = db.one("SELECT * FROM findings WHERE scan_id=? AND key=?", (scan_id, key))
    if not f:
        return
    score = round(f["severity"] * f["impact"] * confidence, 2)
    db.execute("UPDATE findings SET confidence=?, score=?, rationale=?, detail=? WHERE id=?",
               (confidence, score, f"{note} {f['rationale'] or ''}",
                (f["detail"] or "") + f"\nCorrelation: {note}", f["id"]))


def _record(scan_id, kind, subject, passive_key, active_key, result, note):
    db.execute("INSERT INTO correlations(scan_id, kind, subject, passive_key, active_key, result, note) "
               "VALUES (?,?,?,?,?,?,?)", (scan_id, kind, subject, passive_key, active_key, result, note))


def run(ctx, summary: dict) -> dict:
    sid = ctx.scan_id
    lab = summary.get("lab") or {}
    nm = lab.get("nmap") or {}
    if not nm.get("ran"):
        _record(sid, "port", ctx.target, None, None, "SKIPPED", "Nmap did not run; nothing to correlate.")
        return {"skipped": True}

    # Passive ports that belong to the host Nmap scanned (same IP, or published for this hostname).
    hosts = (summary.get("attack_surface") or {}).get("hosts") or {}
    passive = {}
    for f in db.rows("SELECT key FROM findings WHERE scan_id=? AND key LIKE ?", (sid, PORT_KEY + "%")):
        ip, port = f["key"][len(PORT_KEY):].rsplit(":", 1)
        if ip == nm.get("ip") or ctx.target in (hosts.get(ip, {}).get("hosts") or []):
            passive[int(port)] = f["key"]
    active = {p["port"]: p for p in nm.get("ports", [])}
    counts = {"CONFIRMED": 0, "NEW (active only)": 0, "NOT CONFIRMED": 0, "NOT TESTED": 0}

    for port in sorted(set(passive) | set(active)):
        a_key = f"lab:nmap:{port}/{active[port]['proto']}" if port in active else None
        if port in passive and port in active:
            note = f"Confirmed by Nmap: {port}/tcp open ({active[port]['service']} {active[port]['version']})."
            _update(sid, passive[port], 1.0, note)
            db.execute("DELETE FROM findings WHERE scan_id=? AND key=?", (sid, a_key))   # merged, no double count
            result = "CONFIRMED"
        elif port in active:
            note = "Open in Nmap but not indexed by Shodan/Censys: new exposure found only by the active check."
            db.execute("UPDATE findings SET title='[NEW] ' || title, detail=COALESCE(detail,'') || ? "
                       "WHERE scan_id=? AND key=?", ("\nCorrelation: " + note, sid, a_key))
            result = "NEW (active only)"
        else:
            note = "Listed by Shodan/Censys but not open in Nmap now (closed since indexing, or filtered)."
            _update(sid, passive[port], 0.5, note)
            result = "NOT CONFIRMED"
        counts[result] += 1
        _record(sid, "port", f"{ctx.target}:{port}", passive.get(port), a_key, result, note)

    # CVEs: passive (banner-based) vs Nuclei templates (active).
    nuclei_ran = lab.get("nuclei") is not None
    nuclei_cves = {c for item in (lab.get("nuclei") or []) for c in item.get("cves", [])}
    passive_cves = {f["key"].split(":", 1)[1] for f in
                    db.rows("SELECT key FROM findings WHERE scan_id=? AND feature='vulns' AND key LIKE 'vulns:CVE-%'", (sid,))}
    for cve in sorted(nuclei_cves | passive_cves):
        if cve in nuclei_cves and cve in passive_cves:
            note = f"{cve} confirmed by a Nuclei template (active)."
            _update(sid, f"vulns:{cve}", 1.0, note)
            result = "CONFIRMED"
        elif cve in nuclei_cves:
            note = f"{cve} found only by Nuclei (no passive banner evidence)."
            result = "NEW (active only)"
        elif not nuclei_ran:
            note = f"{cve} not tested: Nuclei is not installed, so only the passive banner evidence exists."
            result = "NOT TESTED"
        else:
            note = f"{cve} inferred from a banner; no Nuclei template matched (not proven exploitable)."
            result = "NOT CONFIRMED"
        counts[result] += 1
        _record(sid, "cve", cve, f"vulns:{cve}" if cve in passive_cves else None,
                "nuclei" if cve in nuclei_cves else None, result, note)
    return counts
