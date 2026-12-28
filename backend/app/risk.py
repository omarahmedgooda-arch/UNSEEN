"""Feature 6a - Risk Score.

How each factor is chosen (the 'rationale' column explains every finding):
  Severity (1-5)  = how bad the weakness is.
     CVEs: from the CVSS v3 base score published by NVD (>=9 ->5, >=7 ->4, >=4 ->3, else 2),
           forced to 5 if the CVE is in the CISA KEV catalogue (exploited in the wild),
           +1 (max 5) if FIRST EPSS probability >= 0.5 (likely to be exploited in the next 30 days).
     Others: fixed by finding type (e.g. exposed database port = 4, missing DMARC = 3, subdomain = 1).
  Impact (1-5)    = what the organisation loses if it is abused (data, accounts, reputation).
  Confidence      = how sure we are: high 1.0 (direct record, e.g. DNS), medium 0.75 (inferred, e.g.
                    banner-based CVE), low 0.5 (keyword match / source gap).

Finding score = severity (1-5) x impact (1-5) x confidence (low 0.5 / medium 0.75 / high 1.0)  -> 0.5 .. 25

Overall exposure score (0-100), realistic model (config.REALISTIC_SCORING, the default):
  Each KIND of problem (finding category) counts once, by its worst finding: 700 subdomains are one
  fact about size, not 700 problems. Points by band: Critical 55, High 22, Medium 7, Low 1.5.
  Only a real, confirmed problem gives points (see gives_points). These give nothing: something we looked for and did
  not find, a source that did not answer, good news, normal facts about any site, and leads that are not confirmed.
  The point total is mapped through a diminishing-returns curve  score = 100 x raw / (raw + 55)  so no
  single finding maxes the grade and many minor issues do not pile up to 100.
  The weights are the team's own choice; they are not copied from any vendor.
Legacy model (UNSEEN_REALISTIC_SCORING=false, the first version):
  4 x highest finding score + 1 per finding scoring >= 10 (capped at 100).
Band: 0-24 Low, 25-49 Medium, 50-74 High, 75-100 Critical.
Same inputs always give the same score (repeatability, TC-05).
"""
from . import config, db


def cvss_to_severity(cvss) -> int:
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        return 1                        # no source says how serious it is, so we do not guess
    return 5 if c >= 9 else 4 if c >= 7 else 3 if c >= 4 else 2


def cve_severity(cvss, in_kev: bool, epss) -> tuple[int, str]:
    sev = cvss_to_severity(cvss)
    why = [f"CVSS v3 {cvss if cvss is not None else 'unknown'} -> severity {sev}"]
    if in_kev:
        sev = 5
        why.append("in CISA KEV (exploited in the wild) -> 5")
    try:
        if epss is not None and float(epss) >= 0.5 and sev < 5:
            sev += 1
            why.append(f"EPSS {float(epss):.2f} >= 0.5 -> +1")
    except (TypeError, ValueError):
        pass
    return sev, "; ".join(why)


def band(score: int) -> str:
    return "Critical" if score >= 75 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"


def finding_band(score: float) -> str:
    return "Critical" if score >= 18 else "High" if score >= 12 else "Medium" if score >= 6 else "Low"


# Points a kind of problem contributes to the overall score, by its severity band (realistic model).
BAND_POINTS = {"Critical": 55.0, "High": 22.0, "Medium": 7.0, "Low": 1.5}
SATURATION = 55.0  # raw points that map to 50/100, so one Critical kind alone scores 50


def scored_findings(findings: list[dict]) -> list[dict]:
    """Real exposures only: a coverage gap ('no public evidence', 'source unavailable', 'not assessed')
    is information about our own coverage, not something exposed, so it never adds to the score or counts.
    The legacy formula counted them, so it keeps them to reproduce the first numbers."""
    if not config.REALISTIC_SCORING:
        return list(findings)
    return [f for f in findings if (f.get("category") or "") != "gap"]


# Kinds that are listed in the report but are not a problem, so they give no points:
NO_POINTS = {
    "gap",                 # not found, or the source did not answer
    "info",                # good news (SPF strict, DMARC enforced, firewall works)
    "subdomain", "exposed_web", "third_party", "archived_docs",      # normal facts: a website, a mail provider, public PDFs
    "archived_potential",  # a link to a file that was never confirmed
}


def gives_points(f: dict) -> bool:
    """True only for a real problem we have evidence for."""
    category, severity = f.get("category") or "info", f.get("severity")
    if category in NO_POINTS:
        return False
    title = f.get("title") or ""
    if title.startswith("Possible ransomware claim") or "(role mailbox)" in title:   # a similar name; info@ is public on purpose
        return False
    return not (severity == 1 and category in ("nuclei", "cve"))             # Nuclei "info", or a CVE nobody has rated


def breakdown(findings: list[dict]) -> list[dict]:
    """Each kind of problem that gave points, with its worst finding. The points add up to the raw total."""
    worst = {}
    for f in findings:
        if gives_points(f) and f["score"] > worst.get(f["category"], {"score": 0})["score"]:
            worst[f["category"]] = f
    rows = [{"finding": f, "band": finding_band(f["score"]), "points": BAND_POINTS[finding_band(f["score"])]}
            for f in worst.values()]
    return sorted(rows, key=lambda x: -x["points"])


def overall(findings: list[dict]) -> dict:
    scored = scored_findings(findings)
    if not scored:
        return {"score": 0, "band": "Low", "high_count": 0, "top_finding_score": 0}
    top = max(f["score"] for f in scored)
    if not config.REALISTIC_SCORING:                      # legacy: restores the first numbers
        high = sum(1 for f in scored if f["score"] >= 10)
        score = min(100, round(top * 4 + high))
        return {"score": score, "band": band(score), "high_count": high, "top_finding_score": top}
    raw = sum(row["points"] for row in breakdown(findings))
    score = round(100 * raw / (raw + SATURATION))
    high = sum(1 for f in scored if finding_band(f["score"]) in ("Critical", "High"))
    return {"score": score, "band": band(score), "high_count": high, "top_finding_score": top}


# Sources the grade depends on. Names in one group do the same job, so one answer is enough.
CORE_SOURCES = [("crt.sh",), ("DNS",), ("Shodan InternetDB",), ("Hudson Rock",), ("XposedOrNot",), ("CISA KEV",),
                ("NVD", "Shodan CVEDB"), ("Wayback CDX",), ("ransomware.live",), ("Ahmia",)]
STEPS = ("attack_surface", "email", "vulns", "documents", "darkweb")


def _failed(status: str) -> bool:
    """No answer: network error, timeout, or HTTP 4xx/5xx. A 404 is an answer: 'no record'."""
    s = str(status)
    return s.startswith(("error", "timeout")) or (s[:3].isdigit() and int(s[:3]) >= 400 and s[:3] != "404")


def missing_sources(scan_id: int) -> list[str]:
    """Core sources that were asked in this scan but never answered, read from the query log."""
    asked, answered, crashed = set(), set(), []
    for q in db.rows("SELECT feature, source, url, status FROM queries WHERE scan_id=? ORDER BY id", (scan_id,)):
        if q["url"] == "internal" and q["feature"] in STEPS:      # our own step stopped with an error
            crashed.append(f"{q['feature'].replace('_', ' ')} step")
            continue
        name = q["source"].split(" (")[0]                         # "NVD (NIST)" -> "NVD"
        asked.add(name)
        if not _failed(q["status"]):
            answered.add(name)
    # Answered with something unreadable (e.g. an HTML error page): the step recorded it as unavailable.
    for f in db.rows("SELECT title FROM findings WHERE scan_id=? AND title LIKE 'Source unavailable: %'", (scan_id,)):
        answered.discard(f["title"].split(": ", 1)[1])
    return [g[0] for g in CORE_SOURCES if asked & set(g) and not answered & set(g)] + crashed


def for_scan(scan_id: int, findings: list[dict]) -> dict:
    """overall() plus honesty about coverage. Missing data can only hide problems, so the score of an
    incomplete scan is a minimum: 'at least grade D'. A good-looking score (A or B) is not graded at all."""
    r = overall(findings)
    r["missing"] = missing_sources(scan_id)
    # Someone else's email: we only counted breaches, so one number is not enough for a grade.
    r["count_only"] = db.one("SELECT id FROM queries WHERE scan_id=? AND source='XposedOrNot (count only)'",
                             (scan_id,)) is not None
    r["graded"] = not r["count_only"] and (not r["missing"] or r["score"] >= 25)
    return r


def refresh_scores():
    """At start: save the score of every finished scan again, so the scan list always agrees with the result page."""
    for s in db.rows("SELECT id, score FROM scans WHERE status='done'"):
        r = for_scan(s["id"], db.rows("SELECT * FROM findings WHERE scan_id=?", (s["id"],)))
        score = r["score"] if r["graded"] else None
        if score != s["score"]:
            db.execute("UPDATE scans SET score=? WHERE id=?", (score, s["id"]))


def heatmap(findings: list[dict]) -> list[list[int]]:
    """5x5 grid: rows = impact 5..1, cols = severity 1..5, value = number of findings."""
    grid = [[0] * 5 for _ in range(5)]
    for f in findings:
        grid[5 - f["impact"]][f["severity"] - 1] += 1
    return grid
