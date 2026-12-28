"""Automated checks for the main cases TC-01..TC-05 (normal, blocked, privacy, empty, repeat) and the security rules, using the synthetic mock domains,
so they run offline and give the same result every time."""
import re
import time

from fastapi.testclient import TestClient

from app import bounty, db, ownership, scope
from app.main import app

client = TestClient(app, headers={"X-Requested-With": "unseen"})
client.post("/api/auth/register", json={"username": "admin", "password": "lab-password-123"})
client.post("/api/auth/login", json={"username": "admin", "password": "lab-password-123"})


def scan(domain, mode="passive", emails=None):
    r = client.post("/api/scans", json={"domain": domain, "mode": mode, "emails": emails or []})
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    for _ in range(200):
        s = client.get(f"/api/scans/{sid}").json()
        if s["status"] == "done":
            return s
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_tc01_normal_domain_gives_sourced_register():
    s = scan("unseen.test", emails=["j.doe@unseen.test"])
    titles = " | ".join(f["title"] for f in s["findings"])
    assert "Subdomain: dev.unseen.test" in titles                 # subdomains
    assert "Email pattern: {f}.{l}@unseen.test" in titles or "Email pattern: {f}.{last}@unseen.test" in titles
    assert "Exposed service" in titles                             # exposed services
    assert "Third-party dependency" in titles
    features = {f["feature"] for f in s["findings"]}
    assert {"attack_surface", "email", "vulns", "documents", "darkweb"} <= features   # all 5 collectors
    queries = client.get(f"/api/scans/{s['id']}/queries").json()
    assert queries and all(q["ts"] and q["url"] and q["source"] for q in queries)  # dated, sourced log
    assert all(re.fullmatch(r"[0-9a-f]{64}", q["sha256_stored"]) for q in queries)  # SHA-256 evidence
    assert 0 < s["risk"]["score"] <= 100
    r = client.get(f"/api/scans/{s['id']}/evidence.zip")
    assert r.status_code == 200 and len(r.headers["X-SHA256"]) == 64


def test_tc02_unapproved_domain_is_blocked_and_logged():
    r = client.post("/api/scans", json={"domain": "not-approved-example.com"})
    assert r.status_code == 403
    assert "written authorisation" in r.json()["detail"]["reason"]
    log = db.rows("SELECT * FROM scope_log WHERE domain='not-approved-example.com'")
    assert log and log[-1]["decision"] == "BLOCKED"
    # Recording a written authorisation unlocks PASSIVE only; active stays blocked for non-lab domains.
    client.post("/api/scope/authorize", json={"domain": "not-approved-example.com",
                                              "approved_by": "Domain Owner", "reference": "email 2026-12-19"})
    assert scope.check("not-approved-example.com", "passive", 1)[0] is True
    assert scope.check("not-approved-example.com", "active", 1)[0] is False   # written approval != ownership
    r = client.post("/api/scans", json={"domain": "not-approved-example.com", "mode": "active"})
    assert r.status_code == 403


def test_tc03_personal_data_is_redacted_before_storage():
    s = scan("unseen.test", emails=["j.doe@unseen.test"])
    stored = " ".join((q["body"] or "") for q in client.get(f"/api/scans/{s['id']}/queries").json())
    stored += " ".join(f["title"] + " " + (f["detail"] or "") for f in s["findings"])
    for personal in ["j.doe@unseen.test", "sara.hassan@unseen.test", "m.ali@unseen.test",
                     "+20 100 123 4567", "Jane Doe"]:
        assert personal not in stored, personal
    assert "[REDACTED-EMAIL]" in stored and "[REDACTED-PHONE]" in stored and "[REDACTED-PERSON]" in stored
    assert s["summary"]["redactions"] > 0                          # redaction note in report


def test_tc04_no_records_says_no_public_evidence():
    s = scan("empty.test")
    titles = [f["title"] for f in s["findings"]]
    assert "No public evidence found: subdomains / certificates" in titles
    detail = next(f["detail"] for f in s["findings"] if f["title"].startswith("No public evidence found: sub"))
    assert "does NOT prove that nothing exists" in detail
    assert not any(t.startswith("Subdomain:") for t in titles)


def test_whois_rdap_registration_is_info_not_a_finding():
    import json
    s = scan("unseen.test")
    reg = s["summary"]["attack_surface"]["registration"]
    # Registry data is captured: registrar (an organisation), key dates and name servers.
    assert reg and reg["registrar"] == "UNSEEN Lab Registrar"
    assert reg["created"] == "2024-02-11" and reg["expires"] == "2027-02-11"
    assert "ns1.unseen.test" in reg["nameservers"] and reg["status"]
    # Registrant contact details (TC-03) are NEVER extracted into the stored result...
    blob = json.dumps(reg)
    for personal in ["registrant.jdoe@unseen.test", "+20 155 234 5566", "REDACTED FOR PRIVACY"]:
        assert personal not in blob, personal
    # ...and the personal email/phone are redacted in the raw query log too.
    stored = " ".join((q["body"] or "") for q in client.get(f"/api/scans/{s['id']}/queries").json())
    assert "registrant.jdoe@unseen.test" not in stored and "[REDACTED-EMAIL]" in stored
    # Shown as information, so it must NOT add a scored finding (keeps the finding count stable).
    assert not any("registration" in f["title"].lower() or "whois" in f["title"].lower()
                   or "rdap" in (f["source"] or "").lower() for f in s["findings"])
    # A TLD with no public RDAP (empty.test here) records no registration, and is not an error.
    assert scan("empty.test")["summary"]["attack_surface"]["registration"] is None


def fake_xon(monkeypatch, breaches=("Adobe", "SecretForum", "LinkedIn"), status=200):
    """Replace the real web call: XposedOrNot answers with `breaches`; returns the list of URLs that were asked."""
    from app import evidence
    asked = []

    class Answer:
        status_code = status
        headers = {}
        text = "raw answer"

        def json(self):
            return {"breaches": [list(breaches)], "email": "someone@example.com"}
    monkeypatch.setattr(evidence.ScanContext, "_get_with_retry",
                        staticmethod(lambda url, params, headers, tries=3: asked.append(url) or Answer()))
    return asked


def email_check(c, email):
    from app import auth
    auth._calls.clear()
    r = c.post("/api/email-check", json={"email": email})
    assert r.status_code == 200, r.text
    for _ in range(200):
        s = c.get(f"/api/scans/{r.json()['id']}").json()
        if s["status"] == "done":
            return s
        time.sleep(0.05)
    raise AssertionError("email check did not finish")


def everything_kept(c, sid):
    """All that is stored or handed out for one scan: database rows, report and evidence ZIP."""
    import io
    import json
    import zipfile
    z = zipfile.ZipFile(io.BytesIO(c.get(f"/api/scans/{sid}/evidence.zip").content))
    rows = [db.rows(f"SELECT * FROM {t} WHERE {k}=?", (sid,)) for t, k in
            (("scans", "id"), ("queries", "scan_id"), ("findings", "scan_id"))]
    return json.dumps(rows + [db.rows("SELECT * FROM scope_log")]) + " ".join(z.read(n).decode() for n in z.namelist())


def test_email_gate_gives_strangers_only_a_count(monkeypatch):
    # Admin creates a fresh team member (open registration is closed after the first account).
    u = f"mate{int(time.time() * 1000) % 100000}"
    own, stranger = f"{u}.me@gmail.com", "stranger.person@gmail.com"
    client.post("/api/auth/register", json={"username": u, "password": "lab-password-123"})
    c = TestClient(app, headers={"X-Requested-With": "unseen"})
    assert c.post("/api/auth/login", json={"username": u, "password": "lab-password-123"}).status_code == 200
    # TC-03: an account can NOT self-declare an email to unlock the details. Until Google proves it, the
    # user's own Gmail is treated like a stranger's: only the number of breaches.
    assert c.post("/api/auth/my-email", json={"email": own}).status_code == 400
    asked = fake_xon(monkeypatch)
    for address in (own, stranger):
        s = email_check(c, address)
        assert s["summary"]["email"]["count_only"] and s["summary"]["email"]["breaches"] == 3
    assert len(asked) == 2 and all("xposedornot" in u for u in asked)
    # A real unapproved domain is still blocked, with an actionable message.
    r = c.post("/api/scans", json={"domain": "some-random-company.com"})
    assert r.status_code == 403 and "authorisation from the admin" in r.json()["detail"]["reason"]
    # The two lab/test domains still pass cleanly for everyone (smooth demo path).
    assert scope.check("unseen.test", "passive", 1)[0] is True
    assert scope.check("empty.test", "passive", 1)[0] is True


def test_tc05_rerun_is_repeatable_with_diff():
    a = scan("unseen.test")
    b = scan("unseen.test")
    d = client.get(f"/api/scans/{b['id']}/diff?against={a['id']}").json()
    assert d["added"] == [] and d["removed"] == [] and d["changed"] == []
    assert d["verdict"].startswith("Same findings")
    assert a["risk"]["score"] == b["risk"]["score"]


def test_active_needs_ownership_proof(monkeypatch):
    client.post("/api/ownership/start", json={"domain": "owned-example.com"})
    assert scope.check("owned-example.com", "active", 1)[0] is False          # not proven yet
    # Simulate public resolvers: 2 of 3 return the token -> quorum met.
    answers = {"1.1.1.1": True, "8.8.8.8": True, "9.9.9.9": False}
    monkeypatch.setattr(ownership, "_dns_step", lambda name, label, ip, value: {
        "check": ip, "kind": "dns", "ok": answers[ip], "result": "", "ms": 1})
    r = client.post("/api/ownership/check", json={"domain": "owned-example.com"}).json()
    assert r["verified"] and r["method"] == "dns" and len(r["sha256"]) == 64 and len(r["steps"]) == 4
    assert scope.check("owned-example.com", "passive", 1)[0] is True
    assert scope.check("owned-example.com", "active", 1)[0] is True           # live re-check passes
    assert scope.check("owned-example.com", "active", 999)[0] is False        # other users cannot
    # Owner removes the TXT record -> live re-check fails -> active refused, proof cleared.
    answers.update({"1.1.1.1": False, "8.8.8.8": False})
    monkeypatch.setattr(ownership, "_file_step", lambda d, v: {"check": "https", "kind": "https", "ok": False, "result": "", "ms": 1})
    assert scope.check("owned-example.com", "active", 1)[0] is False
    assert ownership.is_verified(1, "owned-example.com") is False


def test_security_controls():
    anon = TestClient(app)
    assert anon.get("/api/scans").status_code == 401                           # login required
    assert anon.post("/api/scans", json={"domain": "unseen.test"}).status_code == 403   # CSRF header
    r = client.get("/api/health")
    assert r.headers["X-Frame-Options"] == "DENY" and "default-src 'self'" in r.headers["Content-Security-Policy"]
    u = db.one("SELECT pw_hash FROM users WHERE username='admin'")
    assert "lab-password-123" not in u["pw_hash"]                              # hashed, not plain
    bad = TestClient(app, headers={"X-Requested-With": "unseen"})
    for _ in range(5):
        bad.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.post("/api/auth/login", json={"username": "admin", "password": "lab-password-123"}).status_code == 429


def test_every_finding_explains_score_and_fix():
    s = scan("unseen.test")
    for f in s["findings"]:
        assert "Score = severity" in f["rationale"]
        assert f["playbook"]["steps"]
    kev = next(f for f in s["findings"] if f["title"].startswith("CVE-2021-42013"))
    assert "CISA KEV" in kev["rationale"] and "NVD CVSS v3: 9.8" in kev["detail"]


def test_active_checks_only_on_lab(monkeypatch):
    monkeypatch.setattr(scope, "lab_resolves_privately", lambda d: True)
    assert scope.check("unseen.test", "active", 1)[0] is True
    monkeypatch.setattr(scope, "lab_resolves_privately", lambda d: False)
    assert scope.check("unseen.test", "active", 1)[0] is False       # must resolve to our private lab


def test_passive_active_correlation(monkeypatch):
    """Nmap confirms 8080 (also in Shodan), finds 8000 (new), does not see 80/443 (not confirmed);
    Nuclei confirms CVE-2021-41773."""
    from app.sources import lab

    def fake_lab(ctx):
        for p in (8080, 8000):
            ctx.add_finding("lab", f"Lab open port {p}/tcp http", "", 1, 2, "high", "Nmap", key=f"lab:nmap:{p}/tcp")
        return {"nmap": {"target": ctx.domain, "ip": "127.0.0.1", "ran": True,
                         "ports": [{"port": 8080, "proto": "tcp", "service": "http", "version": "x"},
                                   {"port": 8000, "proto": "tcp", "service": "http", "version": "y"}]},
                "nuclei": [{"template": "CVE-2021-41773", "cves": ["CVE-2021-41773"]}]}
    monkeypatch.setattr(lab, "run", fake_lab)
    monkeypatch.setattr(scope, "lab_resolves_privately", lambda d: True)
    s = scan("unseen.test", mode="active")
    corr = {c["subject"]: c["result"] for c in client.get(f"/api/scans/{s['id']}/correlation").json()}
    assert corr["unseen.test:8080"] == "CONFIRMED"
    assert corr["unseen.test:8000"] == "NEW (active only)"
    assert corr["unseen.test:80"] == "NOT CONFIRMED"
    assert corr["CVE-2021-41773"] == "CONFIRMED" and corr["CVE-2021-42013"] == "NOT CONFIRMED"
    f = {x["key"]: x for x in s["findings"]}
    assert f["attack_surface:port:10.10.10.10:8080"]["confidence"] == 1.0          # upgraded
    assert "lab:nmap:8080/tcp" not in f                                             # merged, not double counted
    assert f["attack_surface:port:10.10.10.10:80"]["confidence"] == 0.5             # downgraded
    assert f["vulns:CVE-2021-41773"]["confidence"] == 1.0


def test_authorised_engagement_four_eyes(monkeypatch):
    letter = ("letter.pdf", b"%PDF-1.4 signed authorisation letter (synthetic)", "application/pdf")
    form = {"domain": "client-example.com", "approver_name": "Domain Owner", "approver_org": "Example Org",
            "scope_note": "client-example.com only, non-destructive", "starts_at": "2026-12-01T00:00",
            "ends_at": "2026-12-31T23:59"}
    r = client.post("/api/engagements", data=form, files={"letter": letter})
    assert r.status_code == 200 and len(r.json()["letter_sha256"]) == 64
    eid = r.json()["id"]
    assert scope.check("client-example.com", "active", 1)[0] is False            # pending
    assert client.post(f"/api/engagements/{eid}/review", json={"approve": True}).status_code == 403  # own request
    # A second admin reviews it.
    uid = client.post("/api/auth/register", json={"username": "second", "password": "second-admin-123"}).json()["id"]
    client.post(f"/api/users/{uid}/role", json={"role": "admin"})
    from app import auth
    auth._failed.clear()          # the brute-force test above locked the shared test-client IP
    other = TestClient(app, headers={"X-Requested-With": "unseen"})
    other.post("/api/auth/login", json={"username": "second", "password": "second-admin-123"})
    assert other.post(f"/api/engagements/{eid}/review", json={"approve": True, "note": "letter checked"}).json()["status"] == "approved"
    monkeypatch.setattr(db, "now", lambda: "2026-12-15T12:00:00Z")                  # inside the window
    assert scope.check("client-example.com", "active", 1)[0] is True
    monkeypatch.setattr(db, "now", lambda: "2027-02-01T12:00:00Z")                  # window over
    assert scope.check("client-example.com", "active", 1)[0] is False


def test_flaky_source_is_retried(monkeypatch):
    """A public source that answers 503 once, then 200, still gives data (no false 'source failed')."""
    import httpx
    from app import evidence
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        return httpx.Response(503 if len(calls) == 1 else 200, json={"ok": True},
                              request=httpx.Request("GET", url))
    monkeypatch.setattr(evidence.httpx, "get", fake_get)
    monkeypatch.setattr(evidence.time, "sleep", lambda s: None)
    r = evidence.ScanContext._get_with_retry("https://crt.sh/?q=x", None, None)
    assert r.status_code == 200 and len(calls) == 2


def test_google_login_rules(monkeypatch):
    """Google sign-in: state must match, only team emails get in, the session cookie is set."""
    from app import google_auth
    import pytest
    from fastapi import HTTPException
    with pytest.raises(HTTPException):                       # state mismatch (login CSRF)
        google_auth.finish("code", "abc", "xyz")
    monkeypatch.setattr(google_auth, "OPEN_SIGNUP", False)
    with pytest.raises(HTTPException) as e:                  # sign-up closed: stranger refused
        google_auth.user_for("stranger@gmail.com", "sub-1")
    assert e.value.status_code == 403
    monkeypatch.setattr(google_auth, "OPEN_SIGNUP", True)
    sid = google_auth.user_for("customer@gmail.com", "sub-9")  # sign-up open: new normal user, never admin
    assert db.one("SELECT role FROM users WHERE id=?", (sid,))["role"] == "user"
    client.post("/api/users/invite", json={"email": "Teammate@Example.com"})
    uid = google_auth.user_for("teammate@example.com", "sub-2")   # invited teammate -> allowed
    row = db.one("SELECT google_sub, role FROM users WHERE id=?", (uid,))
    assert row["google_sub"] == "sub-2" and row["role"] == "user"
    monkeypatch.setattr(google_auth, "finish", lambda c, s, k: uid)
    r = client.get("/api/auth/google/callback?code=x&state=y", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/app" and "unseen_session=" in r.headers["set-cookie"]


def test_bug_bounty_programmes_follow_their_scope():
    from app import bounty
    from app.evidence import ScanContext
    from app.sources import waf_check
    # Passive is allowed on a programme's main domain; a look-alike domain is still blocked (TC-02 still holds).
    assert scope.check("kubernetes.io", "passive", 1)[0] is True
    assert scope.check("kubernetes-io.com", "passive", 1)[0] is False
    # Active is allowed only on the in-scope host, and the reason names the policy and the rate limit.
    ok, reason = scope.check("hyatt.com", "active", 1)
    assert ok and "meetings.hyatt.com" in reason and "hackerone.com/hyatt" in reason
    # Scope matching: wildcards work, out-of-scope always wins, every active host is in scope.
    hilton = bounty.find("hilton.com")
    assert bounty.in_scope(hilton, "www.hilton.com") and not bounty.in_scope(hilton, "eis.hilton.com")
    assert not bounty.in_scope(bounty.find("hyatt.com"), "hyatt.com")          # apex is not listed by Hyatt
    assert all(bounty.in_scope(p, p["active_host"]) for p in bounty.PROGRAMS.values())
    assert all(0 < p["max_rps"] <= 2 for p in bounty.PROGRAMS.values())        # never faster than 2 req/s
    # Every active HTTP request carries the researcher identification and waits between requests.
    seen = []

    class R:
        status_code, text = 200, "ok"

    def fake_get(url, **kw):
        seen.append(kw["headers"])
        return R()
    import httpx
    old, httpx.get = httpx.get, fake_get
    sleeps = []
    old_sleep, waf_check.time.sleep = waf_check.time.sleep, sleeps.append
    try:
        ctx = ScanContext(0, "kubernetes.io")
        ctx.http_headers, ctx.delay, ctx.light = bounty.headers(), 0.5, True
        ctx.log_query = lambda *a, **k: 0
        ctx.add_finding = lambda *a, **k: None
        waf_check.run(ctx, ["https://kubernetes.io"])
    finally:
        httpx.get, waf_check.time.sleep = old, old_sleep
    assert len(seen) == 6 and all("HackerOne" in h["User-Agent"] and h["X-HackerOne-Research"] for h in seen)
    assert sleeps == [0.5] * 6


def test_scan_quota_per_user(monkeypatch):
    """Every scan is stored with its user; a normal user over the daily quota gets 429, the admin does not."""
    from app import main
    import pytest
    from fastapi import HTTPException
    uid = db.execute("INSERT INTO users(username, pw_salt, pw_hash, role, created_at) VALUES (?,?,?,?,?)",
                     ("quota-user", "", "", "user", db.now()))
    for _ in range(2):
        db.execute("INSERT INTO scans(user_id, domain, mode, status, started_at) VALUES (?,?,?,?,?)",
                   (uid, "unseen.test", "passive", "done", db.now()))
    monkeypatch.setattr(main, "SCANS_PER_DAY", 2)
    with pytest.raises(HTTPException) as e:
        main._quota({"id": uid, "role": "user"})
    assert e.value.status_code == 429
    main._quota({"id": uid, "role": "admin"})
    monkeypatch.setattr(main, "SCANS_PER_DAY", 0)
    main._quota({"id": uid, "role": "user"})


def test_email_details_only_for_proven_addresses(monkeypatch):
    """TC-03. Anyone may type any address, but breach names and infostealer results are for its proven owner.
    A lab address shows everything, and still no address, computer name or password reaches storage."""
    s = email_check(client, "J.Doe@unseen.test")
    titles = " ".join(f["title"] for f in s["findings"])
    assert "Infostealer infection(s) for [REDACTED-EMAIL]@unseen.test: 1" in titles and "known breach" in titles
    kept = everything_kept(client, s["id"])
    for secret in ["j.doe@unseen.test", "SYNTH-PC-01", "Sy*****"]:
        assert secret not in kept, secret

    # A stranger's address, asked by the ADMIN: a count, no names, no infostealer query, no grade.
    asked = fake_xon(monkeypatch)
    s = email_check(client, "some.stranger@gmail.com")
    assert [f["title"] for f in s["findings"]] == ["Found in 3 known breaches: [REDACTED-EMAIL]@gmail.com"]
    assert s["risk"]["graded"] is False and s["score"] is None and s["risk"]["missing"] == []
    assert len(asked) == 1 and "hudsonrock" not in asked[0]
    kept = everything_kept(client, s["id"])
    for secret in ["some.stranger", "Adobe", "SecretForum", "LinkedIn"]:
        assert secret not in kept, secret
    assert "nfostealer" not in " ".join(f["title"] + f["detail"] for f in s["findings"])
    assert "not proven to be yours" in client.get(f"/api/scans/{s['id']}/report.html").text

    # Not in any breach, and no answer from the source, are two different results.
    fake_xon(monkeypatch, status=404)
    assert email_check(client, "clean@gmail.com")["summary"]["email"]["breaches"] == 0
    fake_xon(monkeypatch, status=503)
    s = email_check(client, "clean@gmail.com")
    assert s["summary"]["email"]["breaches"] is None and s["risk"]["missing"] == ["XposedOrNot"]


def test_who_may_see_email_details(monkeypatch):
    """Bug bounty domains, the admin's approval and a written authorisation give a count only. Proof of
    ownership, or the user's own Google-verified address, gives the details."""
    kim, me = _signup(monkeypatch, "kim")
    rid = kim.post("/api/requests", json={"domain": "kim-shop.com", "reason": "my own shop"}).json()["id"]
    _admin().post(f"/api/requests/{rid}/review", json={"approve": True, "active": False})
    fake_xon(monkeypatch)
    count_only = lambda c, x: "count_only" in email_check(c, x)["summary"]["email"]          # noqa: E731
    assert count_only(kim, "someone@gitlab.com") and count_only(kim, "staff@kim-shop.com")
    assert count_only(client, "staff@not-approved-example.com")                              # the admin's written list
    refused = kim.post("/api/scans", json={"domain": "kim-shop.com", "emails": ["staff@kim-shop.com"]})
    assert refused.status_code == 400 and "prove the domain is yours" in refused.json()["detail"]
    db.execute("DELETE FROM verifications WHERE user_id=?", (me["id"],))
    db.execute("INSERT INTO verifications(user_id, domain, token, created_at, verified_at, method) VALUES (?,?,?,?,?,?)",
               (me["id"], "kim-shop.com", "t", db.now(), db.now(), "dns"))
    assert not count_only(kim, "staff@kim-shop.com")
    assert count_only(client, "staff@kim-shop.com")                                          # kim's proof is kim's only
    db.execute("UPDATE users SET email='kim@gmail.com' WHERE id=?", (me["id"],))
    assert count_only(kim, "kim@gmail.com")                                                  # typed by the admin, not proven
    db.execute("UPDATE users SET google_sub='sub-kim' WHERE id=?", (me["id"],))
    own = email_check(kim, "kim@gmail.com")
    assert "count_only" not in own["summary"]["email"] and own["previous_scan"] is None
    # The admin cannot open or list another person's email check.
    assert _admin().get(f"/api/scans/{own['id']}").status_code == 404
    assert _admin().get(f"/api/scans/{own['id']}/queries").status_code == 404
    assert own["id"] not in [x["id"] for x in _admin().get("/api/scans").json()]


def test_email_checks_are_rate_limited(monkeypatch):
    """The Email box must not be usable for testing lists of addresses, not even by the admin."""
    from app import auth, main
    monkeypatch.setattr(main, "run_scan", lambda sid, *a: db.execute("UPDATE scans SET status='done' WHERE id=?", (sid,)))
    main._scan_times.clear()
    auth._calls.clear()
    codes = []
    for i in range(11):
        codes.append(client.post("/api/email-check", json={"email": f"person{i}@gmail.com"}).status_code)
        time.sleep(0.05)
    assert codes == [200] * 10 + [429]
    assert client.post("/api/email-check", json={"email": "j.doe@unseen.test"}).status_code == 200   # lab: no such limit
    auth._calls.clear()
    main._scan_times.clear()


def test_domain_and_email_modes_accept_only_their_own_input():
    """Domain mode refuses an email, Email mode refuses a domain, so each mode runs only its own checks.
    The email check is passive only: it never runs the lab (active) checks."""
    r = client.post("/api/scans", json={"domain": "j.doe@unseen.test", "mode": "passive"})
    assert r.status_code == 400 and "Choose Email" in r.json()["detail"]
    r = client.post("/api/email-check", json={"email": "unseen.test"})
    assert r.status_code == 400 and "Choose Domain" in r.json()["detail"]
    from app import scanner
    src = open(scanner.__file__, encoding="utf-8").read()
    assert 'steps = [("email", lambda: check(ctx, emails[0]))]' in src   # email mode = email sources only


def test_admin_sees_api_limits_and_usage():
    """Admin screen lists every source with its limit and our own call count; keys are never returned."""
    from app import apiusage
    data = apiusage.report(check=False)
    rows = {x["source"]: x for x in data}
    for name in ["Shodan API", "Shodan InternetDB", "VirusTotal", "Hunter.io", "NVD (NIST)", "XposedOrNot", "Hudson Rock (Cavalier)"]:
        assert name in rows and rows[name]["limit"]
    assert all(isinstance(x["used_today"], int) for x in rows.values())
    assert "key=" not in str(data).lower()
    assert TestClient(app).get("/api/sources/usage").status_code in (401, 403)   # admin only


def test_env_flag_master_switch_gates_all_real_world_active(monkeypatch):
    """UNSEEN_ALLOW_VERIFIED_ACTIVE=false => only the isolated lab can be actively scanned.
    Bug bounty, owner-verified and approved engagements all drop to passive-only. The lab is unaffected."""
    monkeypatch.setattr(scope, "lab_resolves_privately", lambda d: True)
    # Switch ON (default): lab + an in-scope bug bounty host both allow active.
    monkeypatch.setattr(scope, "ALLOW_VERIFIED_ACTIVE", True)
    assert scope.check("unseen.test", "active", 1)[0] is True
    assert scope.check("hyatt.com", "active", 1)[0] is True
    # Switch OFF: lab still allowed, every real-world target refused (passive stays available).
    monkeypatch.setattr(scope, "ALLOW_VERIFIED_ACTIVE", False)
    assert scope.check("unseen.test", "active", 1)[0] is True
    ok, reason = scope.check("hyatt.com", "active", 1)
    assert ok is False and "turned off" in reason
    assert scope.check("hyatt.com", "passive", 1)[0] is True          # passive is never affected


def test_env_file_is_read_before_settings():
    """Every setting honours .env, not only the API keys: _load_env_file runs before any os.getenv in config.
    (Regression: LAB_TARGETS / ALLOW_VERIFIED_ACTIVE used to be read before .env loaded, so .env was ignored.)"""
    import inspect
    from app import config
    src = inspect.getsource(config)
    assert src.index("_load_env_file()") < src.index('os.getenv("UNSEEN_ALLOW_VERIFIED_ACTIVE"')
    assert src.index("_load_env_file()") < src.index('os.getenv("UNSEEN_LAB_TARGETS"')


def test_nuclei_runs_safely_and_parses(monkeypatch):
    """Nuclei actually runs (no longer skipped), with the non-destructive, offline flags, and its JSONL is
    turned into findings + CVEs. Earlier builds never ran Nuclei; this guards that it does."""
    from app.evidence import ScanContext
    from app.sources import lab

    sample = (
        '{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 Path Traversal",'
        '"severity":"critical","classification":{"cve-id":["CVE-2021-41773"]}},"matched-at":"http://unseen.test:80"}\n'
        '{"template-id":"tech-detect:nginx","info":{"name":"Nginx","severity":"info"},"matched-at":"http://unseen.test:80"}\n'
    )
    captured = {}

    class R:
        returncode, stdout, stderr = 0, sample, ""

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return R()
    monkeypatch.setattr(lab.subprocess, "run", fake_run)
    monkeypatch.setattr(lab.shutil, "which", lambda name: "/usr/local/bin/nuclei")

    ctx = ScanContext(0, "unseen.test")        # mock domain: findings go to a throwaway scan id
    logged = []
    ctx.log_query = lambda *a, **k: logged.append(a) or 1
    found = []
    ctx.add_finding = lambda *a, **k: found.append((a, k))
    ctx.no_evidence = lambda *a, **k: None
    out = lab.nuclei(ctx, ["http://unseen.test:80"])

    cmd = " ".join(captured["cmd"])
    assert "-duc" in captured["cmd"] and "-ni" in captured["cmd"]              # offline, no OAST callbacks
    assert "dos,fuzz,intrusive,brute-force,bruteforce" in cmd                  # destructive templates excluded
    assert out is not None and len(out) == 2                                    # it RAN and parsed 2 results
    assert len(found) == 2                                                       # a finding per Nuclei match
    assert any(f[1].get("category") == "nuclei" for f in found)                 # recorded as Nuclei findings
    assert out[0]["cves"] == ["CVE-2021-41773"]                                 # CVE extracted from the result


def _live_scan(monkeypatch, down):
    """Real-domain code path with a fake network: hosts in `down` refuse to connect, the rest answer 'no data'."""
    import httpx
    from app import evidence, report, scanner
    from app.sources import attack_surface, documents, vulns

    def fake(url, params, headers, tries=3):
        if down == "all" or any(h in url for h in down):
            raise httpx.ConnectError("down")
        empty = {"Answer": []} if "hudsonrock" in url or "cisa" in url else []
        return httpx.Response(200, json=empty, request=httpx.Request("GET", url))

    class Dns:
        def __init__(self, **k): pass
        def resolve(self, *a):
            raise OSError("down") if down == "all" else attack_surface.dns.resolver.NoAnswer()
    monkeypatch.setattr(evidence.ScanContext, "_get_with_retry", staticmethod(fake))
    monkeypatch.setattr(attack_surface.dns.resolver, "Resolver", Dns)
    monkeypatch.setattr(documents.shutil, "which", lambda *_: None)
    client.post("/api/auth/login", json={"username": "admin", "password": "lab-password-123"})   # an earlier test switched user
    sid = db.execute("INSERT INTO scans(user_id, domain, mode, status, started_at) VALUES (1,'live-check.example','passive','queued',?)",
                     (db.now(),))
    scanner.run_scan(sid, "live-check.example", "passive", [])
    r = client.get(f"/api/scans/{sid}")
    assert r.status_code == 200, r.text
    return r.json(), report.build_html(sid)


def test_failed_sources_never_look_like_a_clean_result(monkeypatch):
    s, html = _live_scan(monkeypatch, "all")                      # no internet at all
    assert s["score"] is None and s["risk"]["graded"] is False
    assert {"crt.sh", "DNS", "Hudson Rock", "Wayback CDX", "ransomware.live", "Ahmia"} <= set(s["risk"]["missing"])
    assert "not graded" in html and "crt.sh" in html and "Grade A" not in html
    row = next(x for x in client.get("/api/scans").json() if x["id"] == s["id"])
    assert row["incomplete"] is True and row["score"] is None

    s, html = _live_scan(monkeypatch, ["crt.sh"])                 # one source down: only that one is named
    assert s["risk"]["missing"] == ["crt.sh"] and s["risk"]["graded"] is False
    # Same gap on a scan that already found a critical problem: the grade is a minimum.
    db.execute("INSERT INTO findings(scan_id, feature, key, title, severity, impact, confidence, score, category) "
               "VALUES (?,'email','x','Infostealer',5,5,1,25,'infostealer')", (s["id"],))
    from app import report
    r = client.get(f"/api/scans/{s['id']}").json()["risk"]
    assert r["graded"] is True and r["score"] == 50 and "at least Grade D" in report.build_html(s["id"])

    s, html = _live_scan(monkeypatch, [])                         # everything answered "nothing found": a real A
    assert s["risk"]["missing"] == [] and s["score"] == 0 and "Grade A" in html
    assert scan("unseen.test")["risk"]["missing"] == [] and scan("empty.test")["risk"]["missing"] == []


def test_realistic_score_ignores_size_and_gaps(monkeypatch):
    from app import config, risk
    monkeypatch.setattr(config, "REALISTIC_SCORING", True)
    sub = {"category": "subdomain", "score": 1.0}
    assert risk.overall([sub] * 700)["score"] == risk.overall([sub])["score"]      # size is not risk
    assert risk.overall([{"category": "gap", "score": 0.5}] * 10)["score"] == 0     # no evidence is not a finding
    one = risk.overall([{"category": "infostealer", "score": 25}])["score"]
    two = risk.overall([{"category": "infostealer", "score": 25}, {"category": "cve", "score": 15}])["score"]
    assert one == 50 and one < two < 100                                            # one finding does not decide it
    monkeypatch.setattr(config, "REALISTIC_SCORING", False)
    assert risk.overall([{"category": "infostealer", "score": 25}])["score"] == 100  # first formula


def _signup(monkeypatch, name):
    """A stranger creates their own account on the public server (UNSEEN_OPEN_REGISTER=true)."""
    from app import auth, main
    monkeypatch.setattr(main, "OPEN_REGISTER", True)
    auth._calls.clear()
    auth._failed.clear()
    c = TestClient(app, headers={"X-Requested-With": "unseen"})
    assert c.post("/api/auth/register", json={"username": name, "password": "user-password-123"}).status_code == 200
    assert c.post("/api/auth/login", json={"username": name, "password": "user-password-123"}).status_code == 200
    return c, c.get("/api/auth/me").json()


def _admin():
    c = TestClient(app, headers={"X-Requested-With": "unseen"})
    c.post("/api/auth/login", json={"username": "admin", "password": "lab-password-123"})
    return c


def test_open_signup_creates_normal_users_only(monkeypatch):
    from app import auth, main
    anon = TestClient(app, headers={"X-Requested-With": "unseen"})
    new = {"username": "visitor0", "password": "user-password-123"}
    monkeypatch.setattr(main, "OPEN_REGISTER", False)
    assert anon.post("/api/auth/register", json=new).status_code == 401              # closed: only the admin adds users
    c, me = _signup(monkeypatch, "visitor1")
    assert me["role"] == "user"
    assert c.post(f"/api/users/{me['id']}/role", json={"role": "admin"}).status_code == 403   # cannot promote themselves
    assert c.get("/api/users").status_code == 403
    assert anon.post("/api/auth/register", json={**new, "username": "Admin"}).status_code == 400
    auth._calls.clear()
    codes = [anon.post("/api/auth/register", json={**new, "username": f"flood{i}"}).status_code for i in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429                             # 10 accounts per hour from one network
    # The admin can block an account: it is signed out at once and cannot come back.
    assert _admin().post(f"/api/users/{me['id']}/role", json={"role": "blocked"}).status_code == 200
    assert c.get("/api/scans").status_code == 401
    assert c.post("/api/auth/login", json={"username": "visitor1", "password": "user-password-123"}).status_code == 200
    assert c.get("/api/auth/me").status_code == 401


def test_domain_request_needs_the_admin(monkeypatch):
    """User asks -> blocked until the admin approves -> passive only, for that user only -> can be withdrawn."""
    ann, me = _signup(monkeypatch, "ann")
    bob, _ = _signup(monkeypatch, "bob")
    admin, dom = _admin(), "ann-company.example"
    assert ann.post("/api/scans", json={"domain": dom}).status_code == 403            # before asking
    rid = ann.post("/api/requests", json={"domain": f"https://www.{dom}/x", "reason": "My company, I am the owner"}).json()["id"]
    assert ann.post("/api/scans", json={"domain": dom}).status_code == 403            # pending is not approval
    assert ann.post(f"/api/requests/{rid}/review", json={"approve": True}).status_code == 403   # own request
    assert bob.post(f"/api/requests/{rid}/review", json={"approve": True}).status_code == 403
    assert bob.get("/api/requests").json() == []                                     # others' requests are private
    assert [r["domain"] for r in ann.get("/api/requests").json()] == [dom]
    assert any(r["id"] == rid and r["requester"] == "ann" for r in admin.get("/api/requests").json())

    assert admin.post(f"/api/requests/{rid}/review", json={"approve": True}).json()["status"] == "approved"
    assert scope.check(dom, "passive", me["id"])[0] is True
    assert bob.post("/api/scans", json={"domain": dom}).status_code == 403            # approval is personal
    assert ann.post("/api/scans", json={"domain": dom, "mode": "active"}).status_code == 403
    assert ann.post("/api/requests", json={"domain": dom, "reason": "again please"}).status_code == 400
    log = db.rows("SELECT decision, reason FROM scope_log WHERE domain=? AND action='request' ORDER BY id", (dom,))
    assert [x["decision"] for x in log] == ["REQUESTED", "APPROVED"] and "admin id 1" in log[1]["reason"]

    assert admin.post(f"/api/requests/{rid}/review", json={"approve": False}).json()["status"] == "revoked"
    assert scope.check(dom, "passive", me["id"])[0] is False
    assert admin.post(f"/api/requests/{rid}/review", json={"approve": True}).status_code == 400   # needs a new request


def test_request_limits(monkeypatch):
    c, _ = _signup(monkeypatch, "carl")
    ask = lambda d, why="because it is mine": c.post("/api/requests", json={"domain": d, "reason": why}).status_code
    assert ask("not a domain") == 400 and ask("x1.example", "no") == 400
    assert ask("gmail.com") == 400                                                   # public mail provider
    assert ask("unseen.test") == 400                                                 # already allowed
    assert ask("x1.example") == 200 and ask("x1.example") == 409                      # duplicate
    assert ask("x2.example") == 200 and ask("x3.example") == 200 and ask("x4.example") == 429   # 3 waiting at most
    assert client.get("/api/health").json()["signup_open"] is True


def test_active_needs_admin_choice_and_domain_proof(monkeypatch):
    """Public server: the admin's click is not the owner's consent, so active needs BOTH."""
    monkeypatch.setattr(scope, "ALLOW_VERIFIED_ACTIVE", False)
    monkeypatch.setattr(scope, "APPROVED_ACTIVE", True)
    c, me = _signup(monkeypatch, "dina")
    admin, dom, uid = _admin(), "dina-company.example", me["id"]
    proof = {"on": True}
    monkeypatch.setattr(ownership, "_dns_step", lambda name, label, ip, value: {
        "check": ip, "kind": "dns", "ok": proof["on"], "result": "", "ms": 1})
    monkeypatch.setattr(ownership, "_file_step", lambda d, v: {"check": "https", "kind": "https", "ok": False, "result": "", "ms": 1})
    address = {"ip": "93.184.216.34"}
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (address["ip"], 0))])

    rid = c.post("/api/requests", json={"domain": dom, "reason": "I own this company"}).json()["id"]
    admin.post(f"/api/requests/{rid}/review", json={"approve": True})                 # passive only
    c.post("/api/ownership/start", json={"domain": dom})
    c.post("/api/ownership/check", json={"domain": dom})
    ok, why = scope.check(dom, "active", uid)
    assert not ok and "passive scans only" in why                                    # proof without the admin's choice
    ownership.revoke(uid, dom)

    admin.post(f"/api/requests/{rid}/review", json={"approve": True, "active": True})
    ok, why = scope.check(dom, "active", uid)
    assert not ok and "waiting for domain verification" in why                       # admin's choice without proof
    assert scope.check(dom, "passive", uid)[0] is True
    mine = c.get("/api/requests").json()[0]
    assert mine["verified"] is False and mine["verification"]["instructions"]["dns"]["type"] == "TXT"
    assert "verification" not in [r for r in admin.get("/api/requests").json() if r["id"] == rid][0]   # token stays private

    assert c.post("/api/ownership/check", json={"domain": dom}).json()["verified"]
    ok, why = scope.check(dom, "active", uid)
    assert ok and "admin id 1" in why                                                # both -> allowed, approver logged
    address["ip"] = "172.18.0.2"
    assert scope.check(dom, "active", uid)[0] is False                               # must not scan our own network
    address["ip"] = "93.184.216.34"
    proof["on"] = False
    assert scope.check(dom, "active", uid)[0] is False                               # proof removed -> live re-check fails
    assert scope.check("hyatt.com", "active", uid)[0] is False                       # bug bounty: passive only here
    assert scope.check("elastic.co", "active", 1)[0] is False                        # policy silent: the admin too
    assert scope.check("hyatt.com", "passive", uid)[0] is True


def test_approved_active_is_light_and_one_at_a_time(monkeypatch):
    from app import config, main, scanner
    import pytest
    from fastapi import HTTPException
    seen = {}
    for name in ("attack_surface", "email_exposure", "vulns", "documents", "darkweb", "correlate"):
        monkeypatch.setattr(getattr(scanner, name), "run", lambda *a, **k: {})
    monkeypatch.setattr(scanner.lab, "run", lambda ctx: seen.update(light=ctx.light, delay=ctx.delay) or {})
    monkeypatch.setattr(config, "APPROVED_ACTIVE", True)
    sid = db.execute("INSERT INTO scans(user_id, domain, mode, status, started_at) VALUES (1,'mine.example','active','queued',?)", (db.now(),))
    with pytest.raises(HTTPException) as e:
        main._rate_limit(98765, "active")
    assert e.value.status_code == 429 and "Only one" in e.value.detail
    scanner.run_scan(sid, "mine.example", "active", [])
    assert seen == {"light": True, "delay": 0.2}
    main._rate_limit(98765, "active")                                                # free again


def test_users_never_see_each_others_data(monkeypatch):
    eve, me = _signup(monkeypatch, "eve")
    admin = _admin()
    admin.post("/api/scope/authorize", json={"domain": "secret-client.example", "approved_by": "Domain Owner", "reference": "email 1"})
    assert eve.post("/api/scans", json={"domain": "secret-client.example"}).status_code == 403   # the admin's list is the admin's
    s = eve.get("/api/scope").json()
    assert {a["domain"] for a in s["authorizations"]} == {"unseen.test", "empty.test"}
    assert all(x["user_id"] == me["id"] for x in s["log"])
    sid = eve.post("/api/scans", json={"domain": "unseen.test"}).json()["id"]
    for _ in range(100):
        r = eve.get(f"/api/scans/{sid}").json()
        if r["status"] == "done":
            break
        time.sleep(0.05)
    assert r["previous_scan"] is None and r["risk"]["score"] == 80                    # the admin's older scan is not compared
    import io
    import json
    import zipfile
    z = zipfile.ZipFile(io.BytesIO(eve.get(f"/api/scans/{sid}/evidence.zip").content))
    assert all(x["user_id"] == me["id"] for x in json.loads(z.read("scope_log.json")))


def test_google_never_takes_over_an_existing_account(monkeypatch):
    from app import google_auth
    import pytest
    from fastapi import HTTPException
    monkeypatch.setattr(google_auth, "OPEN_SIGNUP", True)
    first = google_auth.user_for("fady@gmail.com", "sub-fady")
    assert google_auth.user_for("fady.new@gmail.com", "sub-fady") == first            # same Google id, new address
    with pytest.raises(HTTPException) as e:                                          # same address, other Google id
        google_auth.user_for("fady.new@gmail.com", "sub-other")
    assert e.value.status_code == 403
    db.execute("UPDATE users SET email='boss@gmail.com' WHERE username='admin'")      # an account that has a password
    with pytest.raises(HTTPException):
        google_auth.user_for("boss@gmail.com", "sub-boss")
    assert db.one("SELECT google_sub FROM users WHERE username='admin'")["google_sub"] is None
    db.execute("UPDATE users SET email=NULL WHERE username='admin'")
    assert db.one("SELECT role FROM users WHERE id=?", (first,))["role"] == "user"


def test_google_only_mode_and_admin_email(monkeypatch):
    """The server's mode: accounts come from Google only, the configured Google email is the admin, and passwords
    stop working only AFTER that admin has really signed in with Google (no lockout)."""
    from app import auth, config, google_auth
    old = _admin()                                                                    # signed in with a password
    monkeypatch.setattr(config, "GOOGLE_ONLY", True)
    assert _admin().get("/api/auth/me").status_code == 200                            # no Google keys yet: nothing changes
    monkeypatch.setattr(config, "GOOGLE_CLIENT_ID", "id")
    monkeypatch.setattr(config, "GOOGLE_CLIENT_SECRET", "secret")
    monkeypatch.setattr(config, "ADMIN_EMAIL", "the.boss@gmail.com")
    monkeypatch.setattr(google_auth, "ADMIN_EMAIL", "the.boss@gmail.com")
    monkeypatch.setattr(google_auth, "OPEN_SIGNUP", True)
    new = {"username": "sneaky", "password": "user-password-123"}
    anon = TestClient(app, headers={"X-Requested-With": "unseen"})
    assert anon.post("/api/auth/register", json=new).status_code == 403
    assert old.post("/api/auth/register", json=new).status_code == 403
    role = lambda uid: db.one("SELECT role FROM users WHERE id=?", (uid,))["role"]    # noqa: E731
    visitor = google_auth.user_for("visitor@gmail.com", "sub-visitor")
    assert role(visitor) == "user"
    h = anon.get("/api/health").json()
    assert h["password_login"] is True and h["signup_open"] is False                  # the boss is not in yet
    assert _admin().get("/api/auth/me").status_code == 200
    boss = google_auth.user_for("the.boss@gmail.com", "sub-boss-google")
    assert role(boss) == "admin" and google_auth.user_for("the.boss@gmail.com", "sub-boss-google") == boss
    assert anon.get("/api/health").json()["password_login"] is False
    assert old.get("/api/auth/me").status_code == 401                                 # the old password session ended
    r = anon.post("/api/auth/login", json={"username": "admin", "password": "lab-password-123"})
    assert r.status_code == 403 and "Google" in r.json()["detail"]
    anon.cookies.set(auth.COOKIE, auth.create_session(boss))
    assert anon.get("/api/users").status_code == 200
    # Signed in before the setting was corrected: promoted at the next sign-in. Way back in: passwords on again.
    monkeypatch.setattr(google_auth, "ADMIN_EMAIL", "visitor@gmail.com")
    assert role(google_auth.user_for("visitor@gmail.com", "sub-visitor")) == "admin"
    monkeypatch.setattr(config, "GOOGLE_ONLY", False)
    assert _admin().get("/api/auth/me").status_code == 200
    db.execute("DELETE FROM users WHERE id IN (?,?)", (boss, visitor))


def _server_mode(monkeypatch, public=True):
    """The public server's setting; DNS is faked, so nothing is sent to any real site."""
    monkeypatch.setattr(scope, "ALLOW_VERIFIED_ACTIVE", False)
    monkeypatch.setattr(scope, "APPROVED_ACTIVE", True)
    monkeypatch.setattr(scope, "resolves_publicly", lambda h: public)


def test_server_bounty_active_is_for_the_admin_and_six_programmes_only(monkeypatch):
    _server_mode(monkeypatch)
    uid = _signup(monkeypatch, "bountyuser")[1]["id"]
    allowed = {"github.com", "kubernetes.io", "indrive.com", "hilton.com", "hyatt.com", "instacart.com"}
    for d in bounty.PROGRAMS:
        assert scope.check(d, "active", 1)[0] is (d in allowed), d
        assert scope.check(d, "active", uid)[0] is False and scope.check(d, "active", None)[0] is False, d
        assert scope.check(d, "passive", uid)[0] is True, d
    assert db.one("SELECT user_id FROM scope_log WHERE domain='hilton.com' AND decision='ALLOWED' AND action='active'")["user_id"] == 1
    assert scope.check("some-company.com", "active", 1)[0] is False          # the admin still needs a permission
    _server_mode(monkeypatch, public=False)
    assert scope.check("hilton.com", "active", 1)[0] is False                # never our own internal network


def test_admin_adds_a_site_for_active(monkeypatch):
    _server_mode(monkeypatch)
    good = {"site": "https://www.Shop-Example.com/x", "policy": "https://shop-example.com/security-policy",
            "max_per_min": 30, "policy_read": True}
    other, me = _signup(monkeypatch, "siteuser")
    uid = me["id"]
    assert other.post("/api/scope/sites", json=good).status_code == 403
    add = lambda **kw: client.post("/api/scope/sites", json={**good, **kw}).status_code
    for bad in ({"policy": ""}, {"policy": "ok"}, {"policy": "http://shop-example.com/policy page"}, {"policy_read": False},
                {"max_per_min": 5000}, {"max_per_min": 1}, {"site": "not a site"}, {"site": "10.0.0.5"},
                {"site": "unseen.test"}, {"site": "www.elastic.co"}):
        assert add(**bad) == 400, bad
    assert scope.check("shop-example.com", "active", 1)[0] is False
    assert add() == 200
    ok, why = scope.check("shop-example.com", "active", 1)
    assert ok and "www.shop-example.com" in why and "security-policy" in why and "30 requests per minute" in why
    for mode in ("active", "passive"):                                       # nothing changes for a normal user
        assert scope.check("shop-example.com", mode, uid)[0] is False
    names = lambda c: [p["domain"] for p in c.get("/api/scope").json()["bounty_programs"]]
    assert "shop-example.com" in names(client) and "shop-example.com" not in names(other)
    # The scan really gets the exact host, the limit and the light profile.
    from app import scanner
    seen = {}
    monkeypatch.setattr(scanner.lab, "run", lambda ctx: seen.update(vars(ctx)) or {})
    for m in ("attack_surface", "email_exposure", "vulns", "documents", "darkweb"):
        monkeypatch.setattr(getattr(scanner, m), "run", lambda *a, **k: {})
    scan("shop-example.com", mode="active")
    assert (seen["target"], seen["delay"], seen["light"], seen["strict"]) == ("www.shop-example.com", 2.0, True, True)
    assert "HackerOne/" in seen["http_headers"]["User-Agent"]
    assert other.delete("/api/scope/sites/shop-example.com").status_code == 403
    assert client.delete("/api/scope/sites/shop-example.com").status_code == 200
    assert scope.check("shop-example.com", "active", 1)[0] is False


def test_bounty_rate_limit_holds_across_all_tools(monkeypatch):
    """Real sockets against a local server: no two connections start closer than the limit, Nmap included."""
    import shutil
    import socket
    import threading
    from app.evidence import ScanContext
    from app.sources import lab, tls_http, waf_check
    times, srv = [], socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            times.append(time.monotonic())
            c.settimeout(1)
            try:
                c.recv(2000)
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            except OSError:
                pass
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    ctx = ScanContext(0, "rate.test")
    ctx.delay, ctx.light, ctx.strict = 0.2, True, True
    port = srv.getsockname()[1]
    for url in (f"http://127.0.0.1:{port}", f"https://127.0.0.1:{port}"):
        tls_http.run(ctx, [url])
        waf_check.run(ctx, [url])
    time.sleep(ctx.delay)
    tls_http._cert(ctx, "127.0.0.1", port)
    tls_http._old_tls(ctx, "127.0.0.1", port)
    time.sleep(0.1)
    srv.close()
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert len(times) >= 11 and min(gaps) > 0.17, gaps
    for p in bounty.PROGRAMS.values():                                       # Hilton and Hyatt: 100 per minute
        cmd = lab._nmap_cmd("nmap", p["active_host"], True, 0.95 / bounty.delay(p), True)
        rate = float(cmd[cmd.index("--max-rate") + 1])
        assert rate <= p["max_rps"] and "-sV" not in cmd and "--script" not in cmd
        assert p["domain"] not in ("hilton.com", "hyatt.com") or rate * 60 < 100


# ---------------- Results page: easy words (plain.py) ----------------
def test_every_finding_type_has_easy_words():
    """A new finding category without easy words would be shown as 'not a problem', so this must fail first."""
    import re
    from pathlib import Path
    from app import plain, remediation
    code = "".join(p.read_text(encoding="utf-8") for p in (Path(plain.__file__).parent / "sources").glob("*.py"))
    used = set(re.findall(r'category="([a-z_]+)"', code)) | {"cve", "cve_kev", "subdomain", "exposed_web",
                                                             "archived_potential", "archived_docs", "archived_sensitive_file"}
    for c in used - {"info", "gap"}:
        assert c in plain.TITLES and c in remediation.PLAYBOOK
        w = plain.explain({"key": "x", "title": "x", "category": c})
        assert w["kind"] == "problem" and w["what"] and w["todo"] != "No action needed."


def test_easy_words_say_what_is_true():
    from app import plain
    say = lambda title, category, key="k": plain.explain({"key": key, "title": title, "category": category})
    assert "different organisation" in say("Possible ransomware claim (similar name, not confirmed): X by Y",
                                           "ransomware_claim", "darkweb:rl:X:Y")["what"]
    assert say("DMARC enforced", "info", "email:dmarc:ok")["kind"] == "good"
    assert say("No public evidence found: onion search mentions", "gap")["kind"] == "not_found"
    assert say("Source unavailable: Ahmia", "gap")["kind"] == "not_checked"       # no answer is never good news
    assert plain.missing(["crt.sh", "email step"])[1]["area"] == "email"


def test_hostile_input_cannot_slow_or_fill_the_server(monkeypatch, tmp_path):
    """Text, files and servers a user controls: redaction stays fast, the log stays small, reads are bounded."""
    import contextlib
    import socket
    import zipfile
    import httpx
    from app.redact import redact_text
    from app.sources import documents
    start = time.monotonic()
    for text in ("a." * 200_000, "+1 " * 100_000, "author" + " " * 200_000, "a@" * 100_000, "a@" + "b." * 200_000):
        redact_text(text)
    assert time.monotonic() - start < 10                                     # was minutes before the length limits
    assert redact_text("mail j.doe@unseen.test now")[0] == "mail [REDACTED-EMAIL]@unseen.test now"

    assert client.post("/api/scans", json={"domain": "x" * 100_000}).status_code == 403
    assert len(db.one("SELECT domain FROM scope_log ORDER BY id DESC LIMIT 1")["domain"]) == 253
    assert client.delete("/api/ownership/never-started.example").status_code == 404

    sent = []

    class Endless(httpx.SyncByteStream):
        def __iter__(self):
            while len(sent) < 50:
                sent.append(1)
                yield b"x" * 100_000

    @contextlib.contextmanager
    def stream(method, url, **kw):
        yield httpx.Response(200, stream=Endless(), request=httpx.Request(method, url))
    monkeypatch.setattr(ownership.httpx, "stream", stream)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("93.184.216.34", 443))])
    assert not ownership._file_step("example.com", "unseen-verification=x")["ok"] and len(sent) == 1

    doc = tmp_path / "big.docx"                                              # 60 MB of spaces in a tiny file
    with zipfile.ZipFile(doc, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("docProps/core.xml", "<a:title>ok</a:title>" + " " * 60_000_000)
    assert documents._docx_meta(doc) == {"title": "ok"}


def test_only_confirmed_problems_give_points(monkeypatch):
    """Not found, no answer, good news, normal facts and unconfirmed leads give 0 points."""
    from app import config, risk
    monkeypatch.setattr(config, "REALISTIC_SCORING", True)
    nothing = [{"category": c, "score": 6.0, "severity": 2} for c in risk.NO_POINTS] + [
        {"category": "ransomware_claim", "score": 3, "severity": 2, "title": "Possible ransomware claim (similar name, not confirmed): X by Y"},
        {"category": "nuclei", "score": 3, "severity": 1, "title": "Nuclei: tech detect"},
        {"category": "cve", "score": 3, "severity": risk.cve_severity(None, False, None)[0], "title": "CVE-1"}]
    assert risk.overall(nothing)["score"] == 0 and risk.breakdown(nothing) == []
    real = nothing + [{"category": "cve", "score": 12, "severity": 4, "title": "CVE-2"}]
    assert [r["points"] for r in risk.breakdown(real)] == [22.0]
    s = scan("unseen.test")                                      # the page shows the same sum that makes the score
    raw = sum(p["points"] for p in s["points"])
    assert s["risk"]["score"] == s["score"] == round(100 * raw / (raw + 55))


def test_dns_failure_is_not_a_missing_record(monkeypatch):
    """A DNS timeout must not become 'SPF record missing' (22 points)."""
    from app.sources import email_exposure as em

    class Ctx:
        domain = "shop.example.com"
        def __init__(self): self.got = []
        def add_finding(self, feature, title, *a, **k): self.got.append((title, k.get("category")))

    def run(answers):
        ctx = Ctx()
        monkeypatch.setattr(em, "dns_lookup", lambda c, name, rtype: answers.get((name, rtype), []))
        em.check_spf_dmarc(ctx)
        return ctx.got

    d, ns = "shop.example.com", {("shop.example.com", "NS"): ["ns1."]}
    assert run({**ns, (d, "TXT"): None, ("_dmarc." + d, "TXT"): None}) == [("Source unavailable: DNS", "gap")] * 2
    assert run({(d, "NS"): None}) == [("Source unavailable: DNS", "gap")]
    assert [t for t, _ in run(ns)] == ["SPF record missing", "DMARC record missing"]                # really missing
    got = run({**ns, (d, "TXT"): ["v=spf1 -all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]})
    assert got == [("SPF strict (-all)", "info"), ("DMARC enforced", "info")]                       # parent's DMARC counts


def test_sensitive_names_are_whole_words_and_online(monkeypatch):
    from app.sources import attack_surface as a
    assert all(map(a.is_interesting, ("dev.x.com", "old-admin.x.com", "test2.x.com")))
    assert not any(map(a.is_interesting, ("feedback.x.com", "digital.x.com", "latest.x.com", "gold.x.com", "mail.x.com")))

    class Ctx:
        def add_finding(self, feature, title, *args, category="", **k): got[title] = category
    got = {}
    a.subdomain_findings(Ctx(), ["admin.x.com", "dev.x.com", "shop.x.com"], {"dev.x.com", "shop.x.com"}, 1)
    assert got == {"Subdomain: admin.x.com": "subdomain", "Subdomain: dev.x.com": "subdomain_nonprod", "Subdomain: shop.x.com": "subdomain"}


def test_dark_web_result_must_name_the_domain():
    from app.sources import darkweb

    class Ctx:
        mock, domain = True, "example.com"
        def fetch(self, *a, **k):
            r = lambda t: f'<li class="result"><h4>{t}</h4><cite>{"a" * 56}.onion</cite></li>'
            return r("Free examples of com ports") + r("notexample.com shop") + r("Paste about example.com"), 1
        def log_query(self, *a, **k): pass
        def add_finding(self, feature, title, *a, **k): self.title = title
    ctx = Ctx()
    assert len(darkweb.ahmia(ctx)) == 1 and ctx.title == "Onion search mentions: 1"
