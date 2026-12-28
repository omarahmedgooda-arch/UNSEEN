"""Feature 4 - Documents & Dorks: Wayback CDX (archived file URLs, never downloaded),
theHarvester (if installed), exiftool metadata (only on local/lab documents), manual Google dork links."""
import json
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import zipfile
from pathlib import Path

from ..config import HUNTER_API_KEY, LAB_DOCS_DIR, LAB_TARGETS
from ..redact import EMAIL_RE, email_pattern, redact_text

FEATURE = "documents"
EXTS = "pdf|docx?|xlsx?|pptx?|csv|txt|sql|bak|zip|env|log|conf|config|ini|json|xml"
SENSITIVE_EXTS = {"sql", "bak", "env", "log", "conf", "config", "ini", "zip"}
DORKS = [
    ("Documents", "site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx)"),
    ("Config / backups", "site:{d} (ext:env OR ext:bak OR ext:sql OR ext:conf OR ext:log)"),
    ("Login pages", "site:{d} inurl:login OR inurl:admin OR intitle:\"index of\""),
    ("Directory listing", "site:{d} intitle:\"index of\""),
    ("Paste sites", "\"{d}\" site:pastebin.com"),
    ("Code leaks", "\"{d}\" site:github.com"),
]


def wayback(ctx):
    params = {"url": f"*.{ctx.domain}/*", "output": "json", "fl": "original,timestamp,mimetype,statuscode",
              "collapse": "urlkey", "limit": "500", "filter": f"original:.*\\.({EXTS})$"}
    data, qid = ctx.fetch(FEATURE, "Wayback CDX", "https://web.archive.org/cdx/search/cdx",
                          fixture_key="wayback", params=params)
    files = []
    for row in (data or [])[1:]:   # first row is the header: original,timestamp,mimetype,statuscode
        url, ts = row[0], row[1]
        status = str(row[3]) if len(row) > 3 else ""
        ext = url.rsplit(".", 1)[-1].lower()
        files.append({"url": url, "timestamp": ts, "ext": ext, "status": status})
    by_ext = {}
    for f in files:
        by_ext.setdefault(f["ext"], []).append(f)
    for ext, items in sorted(by_ext.items()):
        sensitive = ext in SENSITIVE_EXTS
        # "Served 200" in the archive means the file really was reachable; a 404/redirect/unknown is an
        # archived reference only, NOT a confirmed exposed file, so it is scored much lower (realistic).
        live = [i for i in items if i["status"] == "200"]
        confirmed = bool(live)
        suffix = f" ({len(live)} served 200)" if confirmed else " (archived references, not confirmed live)"
        sample = "\n".join(i["url"] for i in items[:10])
        if sensitive and confirmed:
            sev, imp, conf, cat = 4, 4, "medium", "archived_sensitive_file"
            why = "Config/backup file type served 200 in the archive (confirmed reachable): severity 4, impact 4"
            rec = "Remove from site and request archive exclusion; rotate any secrets they held."
        elif sensitive:
            sev, imp, conf, cat = 2, 2, "low", "archived_potential"
            why = "Sensitive file type seen only as archived references, none served 200 (not confirmed live): severity 2, low confidence"
            rec = "Confirm whether the file is still reachable; if so, remove it and rotate any secrets."
        else:
            sev, imp, conf, cat = 2, 2, "medium" if confirmed else "low", "archived_docs"
            why = "Public document type: severity 2, impact 2" + ("" if confirmed else " (archived references, not confirmed live)")
            rec = "Review documents for metadata and sensitive content."
        ctx.add_finding(
            FEATURE, f"Archived .{ext} files: {len(items)}{suffix}",
            f"URLs listed by Wayback Machine (NOT downloaded/opened by UNSEEN):\n{sample}",
            severity=sev, impact=imp, confidence=conf,
            source="Wayback CDX", evidence_url=f"https://web.archive.org/web/*/{ctx.domain}/*.{ext}*",
            query_id=qid, recommendation=rec,
            key=f"{FEATURE}:wayback:{ext}", category=cat, why=why)
    if data is None:
        ctx.add_finding(FEATURE, "Source unavailable: Wayback CDX", "No answer; coverage gap.", 1, 1, "low",
                        "Wayback CDX", query_id=qid, key=f"{FEATURE}:unavailable:wayback", category="gap")
    elif not files:
        ctx.no_evidence(FEATURE, "archived document/config files", "Wayback CDX", qid)
    return files


def harvester(ctx):
    """theHarvester in passive mode -> emails become PATTERNS only (no personal addresses stored)."""
    raw = None
    if ctx.mock:
        raw, qid = ctx.fetch(FEATURE, "theHarvester", f"theHarvester -d {ctx.domain} -b crtsh,duckduckgo",
                             fixture_key="theharvester")
    else:
        exe = shutil.which("theHarvester") or shutil.which("theharvester")
        if not exe:
            ctx.log_query(FEATURE, "theHarvester", "local tool", "not-installed", "",
                          "theHarvester not in PATH; skipped (optional).")
            return {}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "h"
            cmd = [exe, "-d", ctx.domain, "-b", "crtsh,duckduckgo,hackertarget,rapiddns", "-f", str(out)]
            try:
                subprocess.run(cmd, capture_output=True, timeout=300)
                p = out.with_suffix(".json")
                text = p.read_text(encoding="utf-8") if p.exists() else "{}"
                ctx.log_query(FEATURE, "theHarvester", " ".join(cmd[:-2]), "done", text)
                raw = json.loads(text)
            except Exception as e:
                ctx.log_query(FEATURE, "theHarvester", " ".join(cmd[:-2]), "error", "", str(e))
                return {}
    raw = raw or {}
    emails = [e for e in raw.get("emails", []) if EMAIL_RE.fullmatch(e)]
    patterns = {}
    for e in emails:
        p = email_pattern(e.lower())
        patterns[p] = patterns.get(p, 0) + 1
    for p, n in sorted(patterns.items()):
        role = "role mailbox" in p
        ctx.add_finding(FEATURE, f"Email pattern: {p} ({n} address(es))",
                        "Derived from public sources by theHarvester. Individual addresses are not stored "
                        "(redacted).", 1 if role else 2, 3, "medium", "theHarvester",
                        recommendation="Expect phishing/password-spraying using this pattern; train staff, "
                                       "enforce MFA.", key=f"{FEATURE}:pattern:{p}", category="email_pattern",
                        why="Known address format helps phishing/spraying: severity 2, impact 3")
    if not emails:
        ctx.no_evidence(FEATURE, "public email addresses", "theHarvester")
    return {"patterns": patterns, "hosts": len(raw.get("hosts", []))}


def hunter(ctx):
    """Hunter.io (optional key): the organisation's email FORMAT and how many addresses are public.
    Individual addresses are never stored (the response body is redacted before storage)."""
    if not HUNTER_API_KEY or ctx.mock:
        return {}
    data, qid = ctx.fetch(FEATURE, "Hunter.io", "https://api.hunter.io/v2/domain-search",
                          params={"domain": ctx.domain, "limit": "10"}, headers={"X-API-KEY": HUNTER_API_KEY})
    if not isinstance(data, dict):
        return {}
    d = data.get("data") or {}
    total = (data.get("meta") or {}).get("results", len(d.get("emails") or []))
    pattern = d.get("pattern")
    # TC-03: the raw Hunter reply lists real people's first/last names and addresses, which our text
    # redaction does not reliably catch, so store ONLY the non-personal fields we actually use.
    if qid:
        from .. import db
        from ..evidence import sha256
        clean = json.dumps({"pattern": pattern, "public_addresses": total})
        db.execute("UPDATE queries SET body=?, sha256_stored=?, redactions=?, note=? WHERE id=?",
                   (clean, sha256(clean), 0,
                    "stored only email pattern + count, no addresses or names (TC-03)", qid))
    if pattern:
        ctx.add_finding(FEATURE, f"Email pattern (Hunter.io): {pattern}@{ctx.domain} ({total} public address(es))",
                        "Email format published by Hunter.io. Addresses themselves are not stored.",
                        2, 2, "medium", "Hunter.io", query_id=qid,
                        recommendation="Expect phishing/password-spraying using this pattern; train staff, "
                                       "enforce MFA.", key=f"{FEATURE}:hunter:pattern", category="email_pattern",
                        why="Published address format is useful recon but not a vulnerability: informational (Low)")
    elif total == 0:
        ctx.no_evidence(FEATURE, "public email format", "Hunter.io", qid)
    return {"pattern": pattern, "public_addresses": total}


MAX_META_BYTES = 200_000                 # real document metadata is a few KB
EXIFTOOL_LIMITS = ["--as=300000000", "--cpu=20"]      # 300 MB of memory and 20 s of CPU, then it is stopped


def _docx_meta(path: Path) -> dict:
    meta = {}
    try:
        with zipfile.ZipFile(path) as z:
            for name in ("docProps/core.xml", "docProps/app.xml"):
                if name in z.namelist():
                    with z.open(name) as f:            # read the start only: a small zip can unpack to gigabytes
                        text = f.read(MAX_META_BYTES).decode("utf-8", "ignore")
                    for tag, val in re.findall(r"<(?:\w{1,40}:)?(\w{1,60})[^<>]{0,300}>([^<]{1,2000})</", text):
                        meta[tag] = val
    except zipfile.BadZipFile:
        pass
    return meta


def metadata_for_file(ctx, path: Path, label: str):
    exe = shutil.which("exiftool")
    if exe:
        # An uploaded file is untrusted, so exiftool runs with a memory and time limit (prlimit is part of Linux).
        prlimit = shutil.which("prlimit")
        cmd = ([prlimit, *EXIFTOOL_LIMITS] if prlimit else []) + [exe, "-json", str(path)]
        try:
            raw = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
        except subprocess.TimeoutExpired:
            raw = ""
        if len(raw) > MAX_META_BYTES:
            raw = ""
        try:
            meta = json.loads(raw)[0]
        except (ValueError, IndexError):
            meta = {}
        tool = "exiftool"
    else:
        meta = _docx_meta(path)
        raw = json.dumps(meta)
        tool = "python zip/xml fallback (exiftool not installed)"
    qid = ctx.log_query(FEATURE, "exiftool", f"file://{label}", "done", raw, tool)
    keep = {k: v for k, v in meta.items() if k.lower() in {
        "creator", "author", "lastmodifiedby", "producer", "creatortool", "application", "appversion",
        "software", "company", "template", "createdate", "created", "modified", "modifydate", "title"}}
    shown, n = redact_text(json.dumps(keep, ensure_ascii=False))
    software = [str(meta.get(k)) for k in ("Producer", "CreatorTool", "Application", "Software", "AppVersion")
                if meta.get(k)]
    people = any(k.lower() in {"creator", "author", "lastmodifiedby"} for k in keep)
    ctx.add_finding(FEATURE, f"Document metadata: {label}",
                    f"Fields (personal names redacted, {n} redaction(s)): {shown}",
                    severity=2 if (people or software) else 1, impact=2, confidence="high", source=tool,
                    query_id=qid,
                    recommendation="Strip metadata before publishing (exiftool -all= or Office 'Inspect "
                                   "Document'). Software versions help attackers pick exploits.",
                    key=f"{FEATURE}:meta:{label}", category="doc_metadata",
                    why="Metadata reveals names/software versions: severity 2, impact 2")


def lab_metadata(ctx):
    """exiftool only on documents we control (lab docs). We never follow links to download files."""
    if not ctx.mock:
        ctx.log_query(FEATURE, "exiftool", "n/a", "skipped", "",
                      "Real domain: documents are not downloaded (no following file links). "
                      "Upload a document you own on the scan page to inspect its metadata.")
        return
    if ctx.domain not in LAB_TARGETS:      # empty.test has no documents (TC-04)
        ctx.no_evidence(FEATURE, "document metadata", "exiftool (lab documents)")
        return
    for p in sorted(LAB_DOCS_DIR.glob("*")):
        if p.is_file() and p.suffix.lower() in {".docx", ".pdf", ".xlsx", ".pptx", ".jpg", ".png"}:
            metadata_for_file(ctx, p, p.name)


def dorks(ctx):
    links = []
    for name, q in DORKS:
        query = q.format(d=ctx.domain)
        url = "https://www.google.com/search?q=" + urllib.parse.quote(query)
        links.append({"name": name, "query": query, "url": url})
        ctx.log_query(FEATURE, "Google dork (manual)", url, "not-executed", "",
                      "Link generated for the analyst to open manually; UNSEEN does not scrape Google.")
    return links


def run(ctx) -> dict:
    return {"wayback": wayback(ctx), "harvester": harvester(ctx), "hunter": hunter(ctx), "dorks": dorks(ctx),
            "metadata": lab_metadata(ctx)}
