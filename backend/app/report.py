"""Feature 6c - Evidence Report: one self-contained HTML file + an evidence ZIP with SHA-256 manifest.
The HTML is styled as the report page of the UNSEEN site (same dark violet theme as the app)."""
import html
import io
import json
import zipfile

from . import access_requests, config, db, diff, plain, remediation, risk, scope
from .evidence import sha256

FEATURES = {"attack_surface": "Attack surface", "email": "Email exposure",
            "vulns": "Vulnerabilities", "documents": "Documents & dorks",
            "darkweb": "Dark web", "lab": "Active checks"}
e = html.escape

GRADE = [(75, "F"), (50, "D"), (25, "C"), (10, "B"), (0, "A")]
# grade -> (risk word, colour, plain meaning). Colours are the site's severity tokens.
GRADE_META = {"A": ("Very low risk", "#4cb782", "very low exposure"),
              "B": ("Low risk", "#4cb782", "low exposure"),
              "C": ("Moderate risk", "#d6b443", "moderate exposure"),
              "D": ("High risk", "#f2994a", "high exposure"),
              "F": ("Critical risk", "#eb5757", "critical exposure")}
SEV_COLOR = {"Critical": "#eb5757", "High": "#f2994a", "Medium": "#d6b443", "Low": "#4cb782"}
BANDS = ["Critical", "High", "Medium", "Low"]

CSS = """:root{--bg:#09080f;--panel:#100e19;--panel2:#15121f;--line:#201d30;--line2:#2e2846;
--t1:#ece8f7;--t2:#a9a2c2;--t3:#6e6888;--acc:#8f74db;--acc2:#b9a3e8}
*{box-sizing:border-box}
body{font-family:Inter,'Segoe UI',Arial,sans-serif;margin:0;background:var(--bg);color:var(--t1);line-height:1.5;
background-image:radial-gradient(120% 60% at 50% -10%,rgba(143,116,219,.10),transparent 60%)}
.nav{display:flex;align-items:center;justify-content:space-between;padding:18px 28px;border-bottom:1px solid var(--line)}
.brand{font-weight:800;letter-spacing:.32em;font-size:15px;color:var(--t1)}
.navsub{color:var(--t3);font-size:13px}
.wrap{max-width:860px;margin:auto;padding:30px 24px 70px}
.back{color:var(--t3);font-size:13px;margin-bottom:14px}
.dom{font-family:'JetBrains Mono',Consolas,monospace;font-size:26px;margin:0 0 4px;color:var(--t1);word-break:break-all}
.meta{color:var(--t3);font-size:13px;margin-bottom:22px}
.badge{display:inline-block;background:rgba(143,116,219,.14);color:var(--acc2);border:1px solid var(--line2);
border-radius:999px;padding:2px 11px;font-size:11px;font-weight:600;margin-left:10px;vertical-align:middle}
.scorecard{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px 26px;margin-bottom:26px}
.scorerow{display:flex;align-items:center;gap:26px}
.bignum{font-size:60px;font-weight:800;line-height:1;color:var(--t1);letter-spacing:-.02em}
.grade{font-size:16px;font-weight:700}
.counts{color:var(--t2);font-size:13.5px;margin-top:4px}
.authline{color:var(--t3);font-size:12.5px;margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.lead{color:var(--t2);font-size:14px;line-height:1.65;margin:0 0 26px}
.lead b{color:var(--t1)}
.seclabel{color:var(--t3);font-size:12px;text-transform:uppercase;letter-spacing:.12em;margin:26px 0 6px}
.row{border-bottom:1px solid var(--line)}
.row>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:12px;padding:13px 2px}
.row>summary::-webkit-details-marker{display:none}
.dot{width:9px;height:9px;border-radius:50%;flex:none}
.rtitle{flex:1;color:var(--t1);font-size:14px}
.rtitle.mono{font-family:'JetBrains Mono',Consolas,monospace;font-size:13px}
.rscore{color:var(--t3);font-size:13px;font-variant-numeric:tabular-nums}
.rbody{padding:2px 2px 16px 21px}
.lbl{color:var(--t1);font-size:12.5px;font-weight:600;margin:10px 0 3px}
.sub{color:var(--t2);font-size:13.5px;line-height:1.6}
.sub.list{margin:3px 0 0 16px;padding:0}
details.tech{margin-top:10px}
details.tech>summary{cursor:pointer;color:var(--acc2);font-size:12.5px;list-style:none}
details.tech>summary::-webkit-details-marker{display:none}
pre{white-space:pre-wrap;margin:7px 0 0;font-size:11.5px;color:var(--t2);background:#0c0a14;border:1px solid var(--line);border-radius:8px;padding:9px}
.fixrow{display:flex;align-items:baseline;gap:11px;padding:10px 2px;border-bottom:1px solid var(--line)}
.fixrow:last-child{border:0}
.fixrow .ft{color:var(--t1);font-size:13.5px}.fixrow .fd{color:var(--t2);font-size:13px;display:block;margin-top:2px}
.block{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 20px;margin-top:26px}
.block h3{margin:0 0 4px;font-size:14px;color:var(--t1)}
.cov{display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--line);font-size:13px;color:var(--t2)}
.cov:last-child{border:0}.cov b{color:var(--t1);font-weight:600}
table{border-collapse:collapse;width:100%;font-size:12px;margin-top:8px}
td,th{border-bottom:1px solid var(--line);padding:7px;text-align:left;color:var(--t2);vertical-align:top}
th{color:var(--t3);font-weight:600}
.mono{font-family:'JetBrains Mono',Consolas,monospace;font-size:10.5px;word-break:break-all;color:var(--t3)}
.warn{border:1px solid #f2994a;border-radius:12px;padding:12px 16px;margin:0 0 22px;color:var(--t2);font-size:13.5px}
.warn b{color:#f2994a}.ok{color:#4cb782;font-size:13.5px}a{color:var(--acc2)}"""


def _scoring_text() -> str:
    if config.REALISTIC_SCORING:
        return ("<b>Overall exposure (0-100):</b> each kind of problem counts once, by its worst finding "
                "(Critical 55, High 22, Medium 7, Low 1.5 points; the weights are our own choice). Things we did not find, sources that did not answer, good news, normal facts and unconfirmed leads add nothing. "
                "The total runs through a diminishing-returns curve, score = 100 &times; points / (points + 55), "
                "so no single finding maxes the grade and many small issues don't pile up to 100. "
                "Grade: A &lt;10, B &lt;25, C &lt;50, D &lt;75, F &ge;75.")
    return ("<b>Overall exposure (0-100):</b> 4 &times; the highest finding score, + 1 per finding scoring 10 or more "
            "(capped at 100). Grade: A &lt;10, B &lt;25, C &lt;50, D &lt;75, F &ge;75.")


def build_html(scan_id: int) -> str:
    scan = db.one("SELECT * FROM scans WHERE id=?", (scan_id,))
    findings = db.rows("SELECT * FROM findings WHERE scan_id=? ORDER BY score DESC, id", (scan_id,))
    queries = db.rows("SELECT * FROM queries WHERE scan_id=? ORDER BY id", (scan_id,))
    summary = json.loads(scan["summary"] or "{}")
    r = risk.for_scan(scan_id, findings)
    grade = next(g for limit, g in GRADE if r["score"] >= limit)
    risk_word, grade_color, grade_plain = GRADE_META[grade]
    # Incomplete scan: the score is a minimum, and a good-looking one is not graded (see risk.for_scan).
    shown_score, grade_line = str(r["score"]), f"{risk_word} &middot; Grade {grade}"
    grade_text = (f"The grade is <b>{grade}</b> ({r['score']}/100) &mdash; <b>{grade_plain}</b>, where A is best and "
                  "F is worst.")
    incomplete = ""
    if r["missing"]:
        if r["graded"]:
            grade_line = f"Incomplete scan &middot; at least Grade {grade}"
            grade_text = f"The grade is <b>at least {grade}</b>: missing data can hide problems, never remove them."
        else:
            shown_score, grade_line, grade_color = "&ndash;", "Incomplete scan &middot; not graded", "#a9a2c2"
            grade_text = "There is <b>no grade</b>, because the missing sources could be hiding problems."
        incomplete = (f"<div class='warn'><b>{len(r['missing'])} source(s) did not answer:</b> "
                      f"{e(', '.join(r['missing']))}.<br>This is not a clean result. Run the scan again later.</div>")
    if r["count_only"]:                    # someone else's email: only the number of breaches was collected
        shown_score, grade_line, grade_color = "&ndash;", "Breach count only &middot; not graded", "#a9a2c2"
        grade_text = e(summary.get("email", {}).get("why_hidden", ""))
    prev = diff.previous_scan(scan)
    d = diff.compare(prev["id"], scan_id) if prev else None
    request = access_requests.approved(scan["user_id"], scan["domain"])
    auth = {}
    if request:
        auth = {"approved_by": "the UNSEEN admin", "reference": f"(request #{request['id']}, {request['reviewed_at'][:10]})"}
    elif scope.has_written_authorisation(scan["domain"], scan["user_id"]):
        auth = db.one("SELECT * FROM authorizations WHERE domain=?", (scan["domain"],))
    real = risk.scored_findings(findings)                    # excludes coverage gaps
    gaps = [f for f in findings if f not in real]
    counts = {b: sum(1 for f in real if risk.finding_band(f["score"]) == b) for b in BANDS}

    # Honest provenance.
    sample = scan["domain"] in config.MOCK_DOMAINS
    sample_badge = "<span class='badge'>Sample data</span>" if sample else ""
    if sample:
        auth_line = "Sample lab domain for demonstration - not a real target."
        source_line = (f"This is a sample scan on our lab domain <b>{e(scan['domain'])}</b> (demonstration data, "
                       "not a real company) &mdash; no attack, only public-style sources.")
    else:
        if auth.get("approved_by"):
            auth_line = f"Authorised by {e(str(auth['approved_by']))} {e(str(auth.get('reference', '')))}".strip()
        elif r["count_only"]:
            auth_line = "Email check: number of known breaches only. The address is not proven to belong to the user."
        else:
            auth_line = "Passive collection within approved scope."
        about = ("one email address at " if scan["mode"] == "email" else "") + f"<b>{e(scan['domain'])}</b>"
        source_line = (f"This scan looked at what the public internet already shows about {about} "
                       "&mdash; no attack, only public sources.")

    actionable = [f for f in real if f["category"] not in ("info", "gap")
                  and not (f["title"] or "").startswith("No public evidence")]
    diff_line = (f" &middot; vs scan #{d['old_scan']}: {e(d['verdict'])}") if d else ""

    out = [f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>UNSEEN report - {e(scan['domain'])}</title>
<style>{CSS}</style></head><body>
<div class="nav"><span class="brand">UNSEEN</span><span class="navsub">External Exposure Report</span></div>
<div class="wrap">
<div class="back">Scan #{scan_id}</div>
<h1 class="dom">{e(scan['domain'])}{sample_badge}</h1>
<div class="meta">{e(scan['mode'])} &middot; {e(scan['started_at'])} &middot; UNSEEN{diff_line}</div>
<div class="scorecard"><div class="scorerow">
<div class="bignum">{shown_score}</div>
<div><div class="grade" style="color:{grade_color}">{grade_line}</div>
<div class="counts">{counts['Critical']} critical &middot; {counts['High']} high &middot; {counts['Medium']} medium &middot; {counts['Low']} low</div></div>
</div><div class="authline">{auth_line}</div></div>
{incomplete}<p class="lead">{source_line} {grade_text}</p>"""]

    # Fix these first
    out.append('<div class="seclabel">Fix these first</div>')
    if actionable:
        for f in actionable[:5]:
            b = risk.finding_band(f["score"])
            todo = plain.explain(f)["todo"]
            out.append(f"<div class='fixrow'><span class='dot' style='background:{SEV_COLOR[b]};align-self:center'></span>"
                       f"<span><span class='ft'>{e(f['title'])}</span><span class='fd'>{e(todo)}</span></span></div>")
    elif r["missing"]:
        out.append("<p class='sub'>Nothing to list yet: the scan is incomplete.</p>")
    else:
        out.append("<p class='ok'>No high-priority issues were found. Keep monitoring.</p>")

    # Findings (thin rows, dot + title + score, expand for Why/Fix/technical)
    out.append('<div class="seclabel">Findings</div>')
    for f in real:
        b = risk.finding_band(f["score"])
        pb = remediation.for_category(f["category"])
        words = plain.explain(f)
        what, todo = words["what"] or "This is good news, not a problem.", words["todo"] or "No action needed."
        steps = "".join(f"<li>{e(x)}</li>" for x in pb["steps"])
        ev = (e(f["evidence_url"] or "") + (f" (query #{f['query_id']})" if f["query_id"] else "")) or "&mdash;"
        mono = " mono" if (f["title"] or "").upper().startswith("CVE-") else ""
        out.append(
            f"<details class='row'><summary><span class='dot' style='background:{SEV_COLOR[b]}'></span>"
            f"<span class='rtitle{mono}'>{e(f['title'])}</span><span class='rscore'>{f'{b} &middot; ' + str(f['score']) if risk.gives_points(f) or not config.REALISTIC_SCORING else 'No points'}</span></summary>"
            f"<div class='rbody'>"
            f"<div class='lbl'>Why</div><div class='sub'>{e(what)}</div>"
            f"<div class='lbl'>Fix</div><div class='sub'>{e(todo)}</div>"
            f"<details class='tech'><summary>Technical detail</summary>"
            f"<pre>{e(f['detail'] or '')}</pre>"
            f"<div class='sub' style='margin-top:7px'><b>Why this score:</b> {e(f['rationale'] or '')}</div>"
            f"<div class='sub' style='margin-top:7px'><b>Fix steps:</b><ol class='sub list'>{steps}</ol>{e(pb['ref'])}</div>"
            f"<div class='mono' style='margin-top:6px'>Evidence: {ev}</div>"
            f"<div class='sub' style='margin-top:4px'>Source: {e(f['source'] or '')}</div></details></div></details>")

    # How scoring works + scope (folded, calm)
    out.append(f"""<div class="block"><details><summary style="cursor:pointer;color:var(--acc2);font-size:13px;list-style:none">How the score is calculated, and scope / ethics</summary>
<div class="sub" style="margin-top:10px">Finding score = Severity (1-5) &times; Impact (1-5) &times; Confidence (high 1.0 / medium 0.75 / low 0.5).
CVE severity comes from the NVD CVSS v3 base score, forced to 5 for CISA KEV (exploited in the wild), +1 when EPSS &ge; 0.5.<br><br>
{_scoring_text()}<br><br>
Passive collection uses third-party sources only. Active checks (Nmap/Nuclei, non-destructive) run only on the lab target or a
domain whose ownership was proven. Personal data is redacted before storage ({summary.get('redactions', 0)} redaction(s)). No leaked
files downloaded, no onion pages visited, no file links followed. An archived file is only treated as exposed when the archive
served it (HTTP 200); a 404/redirect is shown as an unconfirmed reference. "No public evidence" is a coverage note, not a finding.</div></details></div>""")

    # Coverage notes (the gaps - explicitly NOT findings)
    if gaps:
        items = "".join(f"<div class='cov'><span>{e(f['title'])}</span></div>" for f in gaps)
        out.append(f"<div class='block'><h3>Coverage notes</h3><div class='sub'>Sources that returned nothing "
                   f"or did not answer on this date. These are not findings and do not affect the score.</div>{items}</div>")

    # Exposure by area
    out.append('<div class="block"><h3>Exposure by area</h3>')
    any_area = False
    for key, title in FEATURES.items():
        fs = [f for f in real if f["feature"] == key]
        if not fs:
            continue
        any_area = True
        top = max(fs, key=lambda x: x["score"])
        b = risk.finding_band(top["score"])
        out.append(f"<div class='cov'><span><span class='dot' style='background:{SEV_COLOR[b]};display:inline-block;"
                   f"margin-right:8px'></span>{e(title)}</span><b>{b} &middot; {len(fs)} finding(s)</b></div>")
    if not any_area:
        out.append("<div class='sub'>No scored findings in any area.</div>")
    out.append("</div>")

    cov = (summary.get("lab") or {}).get("coverage")
    if cov:
        rows = "".join(f"<div class='cov'><span>{e(str(k)).replace('_', ' ')}</span><b>{e(str(v))}</b></div>"
                       for k, v in cov.items())
        out.append("<div class='block'><h3>Active coverage</h3><div class='sub'>What the active phase actually ran; a "
                   f"missing or failed tool is listed so gaps are never hidden.</div>{rows}</div>")

    corr = db.rows("SELECT * FROM correlations WHERE scan_id=? ORDER BY kind, id", (scan_id,))
    if corr:
        cc = {"CONFIRMED": "#4cb782", "NEW (active only)": "#eb5757", "NOT CONFIRMED": "#6e6888", "SKIPPED": "#6e6888"}
        out.append("<div class='block'><h3>Passive vs active correlation</h3><div class='sub'>What third-party sources "
                   "reported, compared with our own non-destructive checks.</div>"
                   "<table><tr><th>Type</th><th>Item</th><th>Result</th><th>Explanation</th></tr>")
        for c in corr:
            out.append(f"<tr><td>{e(c['kind'])}</td><td>{e(c['subject'])}</td>"
                       f"<td style='color:{cc.get(c['result'], '#6e6888')}'>{e(c['result'])}</td>"
                       f"<td>{e(c['note'] or '')}</td></tr>")
        out.append("</table></div>")

    out.append(f"<div class='block'><h3>Evidence log</h3><div class='sub'>Every outside query, each with a SHA-256 of the "
               f"stored copy &mdash; the audit trail behind every finding.</div>"
               f"<details class='tech' style='margin-top:8px'><summary>Show the full query log ({len(queries)} queries)</summary>"
               "<table><tr><th>#</th><th>Date (UTC)</th><th>Source</th><th>URL / command</th><th>Status</th>"
               "<th>SHA-256 (stored)</th><th>Redactions</th></tr>")
    for q in queries:
        out.append(f"<tr><td>{q['id']}</td><td>{q['ts']}</td><td>{e(q['source'])}</td><td class='mono'>{e(q['url'])}</td>"
                   f"<td>{e(q['status'])}</td><td class='mono'>{q['sha256_stored']}</td><td>{q['redactions']}</td></tr>")
    out.append("</table></details></div></div></body></html>")
    return "\n".join(out)


def _scope_log(scan: dict) -> list[dict]:
    """Scope decisions for this domain. A normal user's evidence holds only their own decisions."""
    if db.one("SELECT id FROM users WHERE id=? AND role!='admin'", (scan["user_id"],)):
        return db.rows("SELECT * FROM scope_log WHERE domain=? AND user_id=?", (scan["domain"], scan["user_id"]))
    return db.rows("SELECT * FROM scope_log WHERE domain=?", (scan["domain"],))


def build_zip(scan_id: int) -> bytes:
    scan = db.one("SELECT * FROM scans WHERE id=?", (scan_id,))
    files = {
        "report.html": build_html(scan_id),
        "findings.json": json.dumps(db.rows("SELECT * FROM findings WHERE scan_id=?", (scan_id,)), indent=2),
        "query_log.json": json.dumps(db.rows("SELECT * FROM queries WHERE scan_id=?", (scan_id,)), indent=2),
        "scope_log.json": json.dumps(_scope_log(scan), indent=2),
        "scan.json": json.dumps(scan, indent=2),
    }
    manifest = "\n".join(f"{sha256(c)}  {n}" for n, c in files.items())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, c in files.items():
            z.writestr(n, c)
        z.writestr("SHA256SUMS.txt", manifest + "\n")
    return buf.getvalue()
