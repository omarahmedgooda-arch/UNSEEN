"""Protection check (control validation) - does the site's WAF / input filtering actually block attacks?

Only runs in ACTIVE mode (lab, verified owner or approved engagement). For each web URL it sends ONE normal
baseline request and a few well-known, harmless TEST strings in a dummy query parameter (?unseen_test=...).
The strings are classic signatures every WAF ruleset (e.g. OWASP CRS) is expected to block; they do not
exploit anything and the dummy parameter is not used by the application. No evasion or bypass tricks are used:
the point is to tell the client honestly what is filtered and what is not.
"""
import time

import httpx

FEATURE = "lab"
TESTS = [
    ("SQL injection signature", {"unseen_test": "1' OR '1'='1' -- "}, None),
    ("Cross-site scripting signature", {"unseen_test": "<script>alert('unseen')</script>"}, None),
    ("Path traversal signature", {"unseen_test": "../../../../etc/passwd"}, None),
    ("Command injection signature", {"unseen_test": "; cat /etc/passwd"}, None),
    ("Known attack-tool User-Agent", {"unseen_test": "1"}, "sqlmap/1.8 (https://sqlmap.org)"),
]
BLOCK_CODES = {403, 406, 429, 501, 503}
WAF_WORDS = ("access denied", "request blocked", "forbidden", "web application firewall", "cloudflare", "mod_security",
             "incapsula", "sucuri", "akamai", "attention required")


def _blocked(base, r) -> bool:
    if r.status_code in BLOCK_CODES and r.status_code != base.status_code:
        return True
    text = r.text[:3000].lower()
    return any(w in text for w in WAF_WORDS) and not any(w in base.text[:3000].lower() for w in WAF_WORDS)


def run(ctx, urls) -> dict:
    results = []
    for url in urls[:4]:
        time.sleep(ctx.delay)                      # bug bounty rate limit (0 for the lab)
        try:
            base = httpx.get(url, params={"unseen_test": "hello"}, timeout=10, verify=False, headers=ctx.http_headers)
        except httpx.HTTPError:
            continue
        rows = []
        for name, params, ua in TESTS:
            headers = dict(ctx.http_headers)
            if ua:   # keep the researcher identification at the end of the test User-Agent
                headers["User-Agent"] = f"{ua} {headers['User-Agent']}"
            time.sleep(ctx.delay)                  # bug bounty rate limit (0 for the lab)
            try:
                r = httpx.get(url, params=params, timeout=10, verify=False, headers=headers)
                rows.append({"test": name, "status": r.status_code, "blocked": _blocked(base, r)})
            except httpx.HTTPError as e:
                rows.append({"test": name, "status": type(e).__name__, "blocked": True})   # connection reset = blocked
        qid = ctx.log_query(FEATURE, "Protection check", url, f"baseline {base.status_code}",
                            "\n".join(f"{x['test']}: HTTP {x['status']} -> {'BLOCKED' if x['blocked'] else 'ALLOWED'}" for x in rows))
        passed = [x["test"] for x in rows if not x["blocked"]]
        blocked = [x["test"] for x in rows if x["blocked"]]
        table = "\n".join(f"{'BLOCKED' if x['blocked'] else 'ALLOWED'}  HTTP {x['status']}  {x['test']}" for x in rows)
        if not blocked:
            ctx.add_finding(FEATURE, f"No WAF / input filtering detected on {url}", table, 3, 3, "medium", "Protection check",
                            query_id=qid, key=f"{FEATURE}:waf:none:{url}", category="waf_missing",
                            why="All 5 classic attack signatures reached the application unfiltered (the app itself may still be safe): severity 3")
        elif passed:
            ctx.add_finding(FEATURE, f"Partial filtering on {url}: {len(passed)}/{len(rows)} test(s) not blocked",
                            table, 2, 3, "medium", "Protection check", query_id=qid, key=f"{FEATURE}:waf:partial:{url}",
                            category="waf_partial", why="Some attack classes are not covered by the WAF rules: severity 2")
        else:
            ctx.add_finding(FEATURE, f"Protection working on {url}: all {len(rows)} attack signatures blocked", table,
                            1, 1, "high", "Protection check", query_id=qid, key=f"{FEATURE}:waf:ok:{url}", category="info",
                            why="Control validated: every test was blocked")
        results.append({"url": url, "baseline": base.status_code, "tests": rows})
    return {"status": "ok" if results else "no web service answered", "results": results}
