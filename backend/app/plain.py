"""Easy words for the results page and the report: what each finding means for a normal person.
Change the wording here. Nothing in this file touches a score, a count or a privacy rule."""
from .remediation import plain_for

# Short title of each kind of problem. Findings with the same title are shown together as one problem.
TITLES = {
    "subdomain_nonprod": "Test, login or admin pages anyone can find",
    "subdomain": "Sub-sites anyone can find",
    "exposed_risky_port": "Sensitive services open to the whole internet",
    "exposed_web": "Normal services that are online",
    "third_party": "Outside companies you depend on",
    "spf": "Others can send email that looks like yours",
    "dmarc": "Fake emails in your name are not blocked",
    "infostealer": "Passwords seen in malware logs",
    "breach_email": "Email address found in known data breaches",
    "cve": "Software with a known weakness",
    "cve_kev": "A weakness hackers are already using",
    "archived_sensitive_file": "Private files saved in a public web archive",
    "archived_potential": "Links to private files, not confirmed",
    "archived_docs": "Old documents still in a public web archive",
    "email_pattern": "Your email address style is easy to guess",
    "doc_metadata": "Hidden details inside a document",
    "ransomware_claim": "A ransomware gang says it attacked you",
    "onion_mention": "Mentioned on the dark web",
    "nuclei": "A security test found something to check",
    "tls_weak": "Old, weak encryption is still allowed",
    "cert_issue": "A problem with the HTTPS certificate",
    "headers_missing": "Browser protections are not turned on",
    "no_https": "Pages open without encryption",
    "cookie_flags": "Login cookies are not fully protected",
    "info_disclosure": "The server tells everyone its exact version",
    "ftp_anon": "Files can be read without a password",
    "smb_signing": "Windows file sharing is not protected",
    "ssh_password": "Remote login accepts passwords",
    "waf_missing": "No web firewall stopped our test attacks",
    "waf_partial": "The web firewall misses some attacks",
}

# Some findings need their own words. Matched by the start of the finding's key or title:
# (title, what it means, what to do)
SPECIAL = {
    "email:spf:plusall": (
        "Anyone is allowed to send email as you",
        "Your SPF record ends in +all, which tells the world that every sender is genuine. Scammers can use that.",
        "Change +all to -all in the SPF record, after listing the services that really send your email."),
    "email:spf:soft": (
        "Fake senders are marked, but not refused",
        "Your SPF record is there, but it only suggests that unknown senders are suspicious. Some fake emails still arrive.",
        "Check that every service that sends your email is listed, then end the record with -all."),
    "email:dmarc:none": (
        "Fake emails in your name are watched, not blocked",
        "Your DMARC record is in monitor mode. You get reports about fake emails, but they are still delivered.",
        "Read the reports for a few weeks, then change p=none to p=quarantine, and later to p=reject."),
    "email:hr:employees": (
        "Staff passwords stolen by malware",
        "Malware on a staff computer copied its saved passwords. With one of them, an attacker can log in like an employee.",
        "Reset the passwords of the affected staff, sign them out everywhere, turn on two-step login and clean the computers."),
    "email:hr:users": (
        "Customer passwords stolen by malware",
        "Some of your users have malware on their own computers, and their login to your site was copied.",
        "Watch for strange logins and offer two-step login. Ask affected users to change their password."),
    "email:hr:3p": (
        "Logins to outside services stolen by malware",
        "Logins to services that this domain uses were found in malware logs.",
        "Change those passwords and turn on two-step login for each service."),
    "Ransomware leak-site claim": (
        TITLES["ransomware_claim"],
        "A gang lists this organisation on its public leak page. The claim can be real, exaggerated or old.",
        "Ask your IT team to check for signs of a break-in today, and check that your backups work. Do not download the leaked files."),
    "Possible ransomware claim": (
        "A ransomware claim against a similar name",
        "A gang named a victim with a name like yours. It is most likely a different organisation.",
        "Check the name and country. If it is not you, there is nothing to do."),
    "archived_potential": (
        TITLES["archived_potential"],
        "A web archive lists links to sensitive file types on your site, but has no working copy. They may never have been public.",
        "Open your own server and check whether the files are still there. If they are, remove them and change any passwords inside."),
    # Good news: shown under "Working well", not as a problem.
    "email:spf:ok": ("Your SPF record refuses unknown senders", "", ""),
    "email:dmarc:ok": ("Fake emails in your name are blocked or sent to spam", "", ""),
    "lab:waf:ok:": ("The web firewall stopped every test attack", "", ""),
}

# "No public evidence found: <this>" -> what we looked for and did not find.
NOT_FOUND = {
    "subdomains / certificates": "No sub-sites in public certificate records",
    "infostealer exposure": "No passwords from this domain in malware logs",
    "infostealer logs for": "Not seen in malware logs",
    "breaches for": "Not in any known data breach",
    "CVEs on indexed services": "No known weaknesses in the services we could see",
    "archived document/config files": "No documents or private files in the web archive",
    "public email format": "No public email address style",
    "Nuclei template matches": "The security test found nothing to report",
    "public email addresses": "No staff email addresses published",
    "document metadata": "No hidden details in documents",
    "ransomware leak-site claims": "No ransomware gang claims an attack",
    "onion search mentions": "No mentions in dark web search",
    "open TCP ports": "No open ports",
}

# Other coverage notes, matched by the start of the title.
NOT_CHECKED = {
    "SPF/DMARC not assessed": "Email protection: the domain's DNS gave no answer",
    "Vulnerabilities not assessed": "Software weaknesses: we saw no server in public records to check",
    "Nmap not installed": "Open ports: the port scanner is not installed",
    "Nmap failed": "Open ports: the port scanner did not finish",
}

# A source that did not answer -> (area on the page, what we could not check because of it).
SOURCES = {
    "crt.sh": ("attack_surface", "sub-sites in certificate records"),
    "DNS": ("email", "DNS records and email protection"),
    "Shodan InternetDB": ("attack_surface", "services open to the internet"),
    "Hudson Rock": ("email", "passwords in malware logs"),
    "XposedOrNot": ("email", "known data breaches"),
    "CISA KEV": ("vulns", "weaknesses hackers are using now"),
    "NVD": ("vulns", "how serious each weakness is"),
    "Wayback CDX": ("documents", "old files in the web archive"),
    "ransomware.live": ("darkweb", "ransomware claims"),
    "Ahmia": ("darkweb", "dark web mentions"),
}


def _match(table: dict, text: str):
    return next((v for start, v in table.items() if text.startswith(start)), None)


def explain(f: dict) -> dict:
    """One finding in easy words. kind = problem | good | not_found | not_checked (where the page shows it)."""
    title, category = f["title"] or "", f["category"] or "info"
    if category == "gap":
        if title.startswith("No public evidence found: "):
            what = title.split(": ", 1)[1]
            if what == "DNS records":            # a working domain always has them, so this is not good news
                return {"kind": "not_checked", "title": "DNS records: we got none for this domain", "what": "", "todo": ""}
            return {"kind": "not_found", "title": _match(NOT_FOUND, what) or f"No public record of {what}", "what": "", "todo": ""}
        source = title.split(": ", 1)[1] if title.startswith("Source unavailable: ") else ""
        words = SOURCES[source][1].capitalize() + f": {source} did not answer" if source in SOURCES else None
        return {"kind": "not_checked", "title": words or _match(NOT_CHECKED, title) or title, "what": "", "todo": ""}
    own = _match(SPECIAL, title) or _match(SPECIAL, f["key"] or "") or _match(SPECIAL, category)
    name, what, todo = own or (TITLES.get(category, title), *plain_for(category))
    return {"kind": "good" if category == "info" else "problem", "title": name, "what": what, "todo": todo}


def missing(sources: list[str]) -> list[dict]:
    """The sources that did not answer (risk.missing_sources) with what each one is for."""
    out = []
    for s in sources:
        area, what = SOURCES.get(s, (s.removesuffix(" step").replace(" ", "_"), "one part of the scan"))
        out.append({"source": s, "area": area, "what": what})
    return out
