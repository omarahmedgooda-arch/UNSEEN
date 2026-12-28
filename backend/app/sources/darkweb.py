"""Feature 5 - Dark Web Exposure: ransomware.live leak-site claims (metadata only) and Ahmia onion
search mentions. UNSEEN never visits .onion pages and never downloads leaked files."""
import re

FEATURE = "darkweb"


def ransomware_live(ctx):
    keyword = ctx.domain.split(".")[0] if len(ctx.domain.split(".")[0]) >= 4 else ctx.domain
    data, qid = ctx.fetch(FEATURE, "ransomware.live", f"https://api.ransomware.live/v2/searchvictims/{keyword}",
                          fixture_key="ransomwarelive")
    if data is None:
        ctx.add_finding(FEATURE, "Source unavailable: ransomware.live", "No answer; coverage gap.", 1, 1, "low",
                        "ransomware.live", query_id=qid, key=f"{FEATURE}:unavailable:rl", category="gap")
        return []
    items = data if isinstance(data, list) else data.get("victims", data.get("data", []))
    claims, unrelated = [], 0
    for v in items or []:
        name = str(v.get("victim") or v.get("post_title") or "")
        site = str(v.get("website") or v.get("domain") or "")
        text = (name + " " + site).lower()
        # whole words only: "uber.com" must not match "kvheli.uber.com", "uber" must not match "Huber"
        exact = re.search(rf"(?<![\w.-])(?:www\.)?{re.escape(ctx.domain.lower())}(?![\w-])", text) is not None
        if not exact and not re.search(rf"\b{re.escape(keyword.lower())}\b", text):
            unrelated += 1          # the word only appears in the post text: another organisation
            continue
        claims.append({"victim": name, "group": v.get("group") or v.get("group_name"),
                       "date": v.get("attackdate") or v.get("discovered"), "country": v.get("country"),
                       "exact_match": exact})
    for c in claims:
        # An EXACT domain match is a serious, high-confidence breach signal. A keyword/similar-name match
        # is likely a different organisation, so it is scored as a low Low (lead to verify), not High.
        if c["exact_match"]:
            sev, imp, conf = 5, 5, "high"
            title = f"Ransomware leak-site claim: {c['victim']} by {c['group']}"
            note = "Domain matches exactly."
            why = "Public ransomware leak claim, exact domain match: severity 5, impact 5 (data breach), high confidence"
        else:
            sev, imp, conf = 2, 3, "low"
            title = f"Possible ransomware claim (similar name, not confirmed): {c['victim']} by {c['group']}"
            note = "Keyword match only - likely a different organisation; verify before treating as yours."
            why = "Similar-name leak claim, not confirmed to be this organisation: severity 2, low confidence (lead to verify)"
        ctx.add_finding(
            FEATURE, title,
            f"Claim date {c['date']}, country {c['country']}. " + note,
            severity=sev, impact=imp, confidence=conf, source="ransomware.live",
            evidence_url=f"https://www.ransomware.live/search?q={keyword}", query_id=qid,
            recommendation="Activate incident response; confirm with the organisation; do NOT download leaked data.",
            key=f"{FEATURE}:rl:{c['victim']}:{c['group']}", category="ransomware_claim", why=why)
    if unrelated:
        ctx.log_query(FEATURE, "ransomware.live", f"filter keyword '{keyword}'", "filtered", "",
                      f"{unrelated} result(s) mention '{keyword}' only in the post text, not in the victim name or "
                      "website: other organisations, not counted as findings.")
    if not claims:
        ctx.no_evidence(FEATURE, "ransomware leak-site claims", "ransomware.live", qid)
    return claims


def ahmia(ctx):
    """Search engine results only (titles + onion host). We do not open any onion link."""
    if ctx.mock:
        html, qid = ctx.fetch(FEATURE, "Ahmia", "https://ahmia.fi/search/", fixture_key="ahmia",
                              params={"q": ctx.domain}, as_json=False)
    else:
        home, _ = ctx.fetch(FEATURE, "Ahmia", "https://ahmia.fi/", as_json=False)
        params = {"q": ctx.domain}
        # Ahmia adds a hidden anti-bot field to its search form; copy it like a browser would.
        m = re.search(r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]+)"', home or "")
        if m:
            params[m.group(1)] = m.group(2)
        html, qid = ctx.fetch(FEATURE, "Ahmia", "https://ahmia.fi/search/", params=params, as_json=False)
    if html is None:
        ctx.add_finding(FEATURE, "Source unavailable: Ahmia", "No answer; coverage gap.", 1, 1, "low", "Ahmia",
                        query_id=qid, key=f"{FEATURE}:unavailable:ahmia", category="gap")
        return []
    results, other = [], 0
    for block in re.findall(r'<li class="result">(.*?)</li>', html, re.S):
        title = re.sub(r"<[^>]+>", "", (re.search(r"<h4>(.*?)</h4>", block, re.S) or [None, ""])[1]).strip()
        onion = (re.search(r"([a-z2-7]{16,56}\.onion)", block) or [None, ""])[0]
        # Ahmia also returns pages that only look similar. Count a result only if it really names the domain.
        if not re.search(rf"(?<![\w-]){re.escape(ctx.domain.lower())}(?![\w-])", re.sub(r"<[^>]+>", " ", block).lower()):
            other += 1
        elif title or onion:
            results.append({"title": title[:150], "onion": onion})
    if other:
        ctx.log_query(FEATURE, "Ahmia", f"filter domain '{ctx.domain}'", "filtered", "",
                      f"{other} result(s) do not name the domain: not counted.")
    if results:
        sample = "\n".join(f"- {r['title']} ({r['onion']})" for r in results[:10])
        ctx.add_finding(FEATURE, f"Onion search mentions: {len(results)}",
                        f"Ahmia index results mentioning the domain (pages NOT visited):\n{sample}",
                        severity=3, impact=3, confidence="low", source="Ahmia", query_id=qid,
                        evidence_url=f"https://ahmia.fi/search/?q={ctx.domain}",
                        recommendation="Analyst reviews titles only; escalate if they suggest leaked data.",
                        key=f"{FEATURE}:ahmia:{len(results)}", category="onion_mention",
                        why="Onion index mention: severity 3, low confidence (titles only, not verified)")
    else:
        ctx.no_evidence(FEATURE, "onion search mentions", "Ahmia", qid)
    return results


def run(ctx) -> dict:
    return {"ransomware": ransomware_live(ctx), "ahmia": ahmia(ctx)}
