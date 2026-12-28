"""Query log + SHA-256 evidence + findings.

Every call to an outside source goes through ScanContext.fetch(), which:
  * calls the source (or reads the synthetic fixture for the mock lab domain),
  * hashes the original response (SHA-256),
  * redacts personal data, hashes the stored copy, and
  * writes one row in the query log (date, source, URL, status) -> TC-01 / TC-05 evidence.
"""
import hashlib
import json
import time
from pathlib import Path

import httpx

from . import db
from .config import HTTP_TIMEOUT, MAX_STORED_BODY, USER_AGENT
from .redact import redact_text

# Synthetic answers for the mock domains (unseen.test, empty.test) -> works offline, same result every run.
ALL_FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "mock_domains.json").read_text(encoding="utf-8"))

CONF = {"low": 0.5, "medium": 0.75, "high": 1.0}


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


class ScanContext:
    def __init__(self, scan_id: int, domain: str):
        self.scan_id = scan_id
        self.domain = domain
        self.mock = domain in ALL_FIXTURES
        self.fixtures = ALL_FIXTURES.get(domain, {})
        self.found = 0
        # Settings for ACTIVE checks. Normal: the domain itself, no pause. Bug bounty programme: scanner.py sets
        # target = the in-scope host, researcher headers, a pause between requests and the light profile.
        self.target = domain
        self.http_headers = {"User-Agent": USER_AGENT}
        self.delay = 0.0
        self.light = False
        self.strict = False         # bug bounty: every connection counts against the programme's limit (lab.py)

    def fixtures_dns(self) -> dict:
        return self.fixtures.get("dns", {})

    # ---------- query log ----------
    def log_query(self, feature, source, url, status, raw="", note="") -> int:
        stored, n = redact_text(raw or "")
        stored = stored[:MAX_STORED_BODY]
        return db.execute(
            "INSERT INTO queries(scan_id, ts, feature, source, url, status, sha256_raw, sha256_stored, "
            "redactions, body, note) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (self.scan_id, db.now(), feature, source, url, status,
             sha256(raw or ""), sha256(stored), n, stored, note),
        )

    def fetch(self, feature: str, source: str, url: str, fixture_key: str | None = None,
              params: dict | None = None, as_json: bool = True, headers: dict | None = None,
              log_url: str | None = None):
        """Return (data, query_id). data is None if the source failed or is unavailable.
        API keys go in headers (or a 'key' param) and are masked, so they never reach the query log."""
        shown = {k: ("***" if k.lower() in {"key", "api_key", "apikey"} else v) for k, v in (params or {}).items()}
        full_url = str(httpx.URL(url, params=shown)) if params else url
        if log_url:                 # e.g. an email inside the URL path: log the redacted form only (TC-03)
            full_url = log_url
        if self.mock:
            key = fixture_key or source
            if key not in self.fixtures:
                qid = self.log_query(feature, source, full_url, "no-data", "", "mock domain: no fixture")
                return None, qid
            raw = json.dumps(self.fixtures[key]) if as_json else self.fixtures[key]
            qid = self.log_query(feature, source, full_url, "200 (fixture)", raw,
                                 "Synthetic fixture for lab mock domain")
            return self.fixtures[key], qid
        try:
            r = self._get_with_retry(url, params, headers)
            raw = r.text
            qid = self.log_query(feature, source, full_url, str(r.status_code), raw)
            if r.status_code == 404:
                return ([] if as_json else ""), qid
            if r.status_code >= 400:
                return None, qid
            if as_json:
                try:
                    return r.json(), qid
                except ValueError:
                    return None, qid
            return raw, qid
        except httpx.HTTPError as e:
            msg = f"{type(e).__name__}"   # no str(e): it could contain the request URL with a key
            qid = self.log_query(feature, source, full_url, "error", "", msg)
            return None, qid

    @staticmethod
    def _get_with_retry(url, params, headers, tries: int = 3):
        """Public sources are often flaky (crt.sh 502, rate limits). Retry twice on timeouts,
        connection errors, 429 and 5xx, waiting 2 s then 4 s (or the server's Retry-After, max 10 s)."""
        for attempt in range(tries):
            last = attempt == tries - 1
            try:
                r = httpx.get(url, params=params, timeout=HTTP_TIMEOUT, follow_redirects=True,
                              headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/html",
                                       **(headers or {})})
            except (httpx.TimeoutException, httpx.TransportError):
                if last:
                    raise
                time.sleep(2 * (attempt + 1))
                continue
            if r.status_code in (429, 500, 502, 503, 504) and not last:
                wait = r.headers.get("Retry-After", "")
                time.sleep(min(float(wait), 10) if wait.isdigit() else 2 * (attempt + 1))
                continue
            return r

    # ---------- findings ----------
    def add_finding(self, feature, title, detail="", severity=1, impact=1, confidence="medium",
                    source="", evidence_url="", query_id=None, recommendation="", key=None,
                    category="info", why=""):
        detail, _ = redact_text(detail or "")
        title, _ = redact_text(title)
        conf = CONF.get(confidence, confidence) if isinstance(confidence, str) else confidence
        score = round(severity * impact * conf, 2)
        conf_label = {1.0: "high", 0.75: "medium", 0.5: "low"}.get(conf, str(conf))
        rationale = (f"{why + '. ' if why else ''}Score = severity {severity} x impact {impact} x "
                     f"confidence {conf} ({conf_label}) = {score}.")
        key = key or f"{feature}:{title}"
        if db.one("SELECT id FROM findings WHERE scan_id=? AND key=?", (self.scan_id, key)):
            return  # same finding already recorded (e.g. two NS records of one provider)
        self.found += 1
        db.execute(
            "INSERT INTO findings(scan_id, feature, key, title, detail, severity, impact, confidence, score, "
            "source, evidence_url, query_id, recommendation, category, rationale) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.scan_id, feature, key, title, detail, severity, impact, conf, score,
             source, evidence_url, query_id, recommendation, category, rationale),
        )

    def no_evidence(self, feature, what, sources, query_id=None):
        """TC-04: say 'no public evidence found', never 'nothing exists'."""
        self.add_finding(
            feature, f"No public evidence found: {what}",
            f"Sources checked: {sources}. This means no public record was found in these sources on "
            f"{db.now()}; it does NOT prove that nothing exists.",
            severity=1, impact=1, confidence="low", source=sources, query_id=query_id,
            recommendation="Record as a limitation; re-check later or with additional sources.",
            key=f"{feature}:none:{what}", category="gap",
            why="Informational: absence of public records, low confidence by design")
