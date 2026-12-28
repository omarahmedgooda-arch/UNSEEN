"""Remediation playbook: for every finding category, HOW to close the risk, with a reference.
Shown under each finding and in the report."""

PLAYBOOK = {
    "subdomain_nonprod": {
        "steps": ["Confirm the owner and whether the host is still needed; decommission it if not.",
                  "Put dev/test/admin hosts behind VPN or SSO (no direct internet access).",
                  "Remove stale DNS records to avoid subdomain takeover."],
        "ref": "NIST CSF 2.0 ID.AM-01/02 (asset inventory); OWASP WSTG-CONF-04"},
    "subdomain": {
        "steps": ["Add the host to the asset inventory with an owner.",
                  "Monitor certificate transparency for new, unexpected names."],
        "ref": "NIST CSF 2.0 ID.AM-01"},
    "exposed_risky_port": {
        "steps": ["Block the port at the firewall/security group; allow only trusted IPs or VPN.",
                  "If remote admin is needed, use a VPN or bastion with MFA instead of exposing it.",
                  "Check the service for default credentials and patch it."],
        "ref": "CIS Controls v8 4.4, 12.2; NIST SP 800-41"},
    "exposed_web": {
        "steps": ["Keep the web server patched; enable HTTPS with HSTS.",
                  "Hide version banners (server_tokens off / ServerSignature Off)."],
        "ref": "OWASP WSTG-CONF-02; CIS Controls v8 7.1"},
    "third_party": {
        "steps": ["Record the provider in the supplier register with a contact.",
                  "Enforce MFA and admin audit logs at the provider."],
        "ref": "NIST CSF 2.0 GV.SC (supply chain)"},
    "spf": {
        "steps": ["Publish one SPF TXT record listing every legitimate sender.",
                  "End it with -all once all senders are listed (hard fail)."],
        "ref": "RFC 7208; M3AAWG email authentication best practices"},
    "dmarc": {
        "steps": ["Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@yourdomain (collect reports).",
                  "After 2-4 weeks of clean reports move to p=quarantine, then p=reject.",
                  "Make sure DKIM signing is enabled for every sender."],
        "ref": "RFC 7489; CISA BOD 18-01"},
    "infostealer": {
        "steps": ["Reset passwords and revoke sessions/tokens for the affected accounts.",
                  "Enforce phishing-resistant MFA.",
                  "Scan/reimage the infected devices (EDR) and check for persistence."],
        "ref": "CISA infostealer guidance; NIST SP 800-63B"},
    "breach_email": {
        "steps": ["Reset the password and stop reuse across sites.",
                  "Enable MFA; brief the user on phishing using the breached data."],
        "ref": "NIST SP 800-63B 5.1.1.2 (check passwords against breach lists)"},
    "cve": {
        "steps": ["Verify the installed version (InternetDB/Shodan infer it from banners).",
                  "Apply the vendor patch listed in the NVD references, or upgrade.",
                  "If patching must wait: restrict access and add a WAF/IPS rule."],
        "ref": "NVD references; NIST SP 800-40r4 (patch management)"},
    "cve_kev": {
        "steps": ["Treat as an emergency: patch or isolate the host now (KEV = exploited in the wild).",
                  "Follow the CISA KEV 'required action' and due date.",
                  "Hunt for signs of compromise on the host (logs, new accounts, web shells)."],
        "ref": "CISA BOD 22-01 + KEV catalogue"},
    "archived_sensitive_file": {
        "steps": ["Remove the file from the web server and block the path.",
                  "Rotate every secret/credential the file contained (.env, .sql, backups).",
                  "Request removal from the Wayback Machine (info@archive.org)."],
        "ref": "OWASP WSTG-CONF-04 (backup/unreferenced files)"},
    "archived_potential": {
        "steps": ["Check on your own server whether the listed files still exist.",
                  "If they do, remove them, block the path and rotate every secret inside."],
        "ref": "OWASP WSTG-CONF-04 (backup/unreferenced files)"},
    "archived_docs": {
        "steps": ["Review public documents for internal information.",
                  "Strip metadata before publishing (exiftool -all= or Office 'Inspect Document')."],
        "ref": "OWASP WSTG-INFO-05"},
    "email_pattern": {
        "steps": ["Expect phishing and password spraying with this address format.",
                  "Enforce MFA, lockout policies and user awareness training."],
        "ref": "MITRE ATT&CK T1589.002 (gather email addresses)"},
    "doc_metadata": {
        "steps": ["Remove author/software metadata before publishing.",
                  "Add metadata stripping to the publishing workflow."],
        "ref": "OWASP WSTG-INFO-05"},
    "ransomware_claim": {
        "steps": ["Start incident response: confirm with the organisation (claims can be false or reused).",
                  "Do NOT download the leaked data; involve legal/CERT (EG-CERT).",
                  "Check backups, rotate credentials, and look for the initial access vector."],
        "ref": "NIST SP 800-61r2 (incident handling); CISA #StopRansomware guide"},
    "onion_mention": {
        "steps": ["Analyst reviews the titles only; escalate if they point to leaked data.",
                  "Monitor for new mentions."],
        "ref": "NIST CSF 2.0 DE.CM"},
    "nuclei": {
        "steps": ["Apply the fix described in the template's remediation/reference.",
                  "Re-run the active check to confirm it is closed."],
        "ref": "ProjectDiscovery template references; OWASP WSTG"},
    "tls_weak": {
        "steps": ["Disable SSLv3, TLS 1.0 and TLS 1.1; allow TLS 1.2 and 1.3 only.",
                  "Use modern AEAD cipher suites (Mozilla 'intermediate' profile)."],
        "ref": "NIST SP 800-52r2; Mozilla Server Side TLS"},
    "cert_issue": {
        "steps": ["Install a valid certificate for the exact hostname (e.g. Let's Encrypt).",
                  "Automate renewal and monitor expiry dates."],
        "ref": "NIST SP 1800-16 (TLS certificate management)"},
    "headers_missing": {
        "steps": ["Add the missing header in the web server / reverse proxy configuration.",
                  "Recommended: HSTS max-age>=31536000, CSP, X-Frame-Options DENY, nosniff, Referrer-Policy."],
        "ref": "OWASP Secure Headers Project; OWASP WSTG-CONF-07"},
    "no_https": {
        "steps": ["Redirect all HTTP requests to HTTPS (301).", "Then enable HSTS."],
        "ref": "OWASP WSTG-CRYP-03"},
    "cookie_flags": {
        "steps": ["Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies."],
        "ref": "OWASP WSTG-SESS-02"},
    "info_disclosure": {
        "steps": ["Hide exact product versions in banners (server_tokens off, ServerTokens Prod)."],
        "ref": "OWASP WSTG-INFO-02"},
    "ftp_anon": {
        "steps": ["Disable anonymous FTP; replace FTP with SFTP.", "Review what files were reachable."],
        "ref": "CIS Controls v8 4.8"},
    "smb_signing": {
        "steps": ["Require SMB signing (GPO: 'Digitally sign communications (always)').", "Never expose SMB (445) to the internet."],
        "ref": "Microsoft SMB signing guidance; CIS Windows benchmark"},
    "ssh_password": {
        "steps": ["Use key-based authentication; set PasswordAuthentication no.", "Add fail2ban / rate limiting."],
        "ref": "CIS Linux benchmark 5.2"},
    "waf_missing": {
        "steps": ["Put a WAF in front of the site (e.g. Cloudflare, AWS WAF, or ModSecurity with the OWASP Core Rule Set).",
                  "Start in detection mode, review logs, then switch to blocking.",
                  "Still fix the code: use parameterised queries and output encoding (a WAF is a second layer)."],
        "ref": "OWASP Core Rule Set; OWASP Top 10 A03:2021 Injection"},
    "waf_partial": {
        "steps": ["Enable the missing rule groups (SQLi, XSS, LFI, RCE, scanner detection) in the WAF.",
                  "Re-run the protection check to confirm all classes are blocked."],
        "ref": "OWASP Core Rule Set paranoia levels"},
    "gap": {
        "steps": ["Record as a limitation in the report; re-run later or with another source."],
        "ref": "Source coverage limits"},
    "info": {"steps": ["No action required; keep for the record."], "ref": ""},
}


def for_category(category: str | None) -> dict:
    return PLAYBOOK.get(category or "info", PLAYBOOK["info"])


# Plain-language layer for the end-user report: one line on what the finding means and why it
# matters to them, and one line on what to do. Same facts as the technical PLAYBOOK above, in
# everyday words. Used by report.py; never changes any score or count.
PLAIN = {
    "subdomain_nonprod": ("A hidden sub-site (like a test or admin page) is visible to anyone on the internet, and these are often less protected.",
                          "Check if you still need it; if yes, put it behind a company login or VPN; if not, take it down."),
    "subdomain": ("A sub-site of your domain can be found publicly. On its own it is low risk, but it is part of what the world can see about you.",
                  "Keep a list of all your sub-sites so none is forgotten or left unpatched."),
    "exposed_risky_port": ("A sensitive service (like a database or remote login) is reachable from the open internet, which is a common way in for attackers.",
                           "Close it to the public, allow only your office or VPN, and make sure it is not using a default password."),
    "exposed_web": ("A normal website or service is online, as expected.",
                    "Just keep it updated and served over HTTPS."),
    "third_party": ("You rely on an outside provider (email, DNS, hosting). If they are breached, you are affected too.",
                    "List your providers and turn on two-factor login with each of them."),
    "spf": ("Your email is not set up to stop other people from faking messages that look like they come from you.",
            "Add an SPF record that lists everyone allowed to send email as your domain."),
    "dmarc": ("Without DMARC, scammers can send emails that look like they are from you (spoofing) to trick your customers or staff.",
              "Publish a DMARC record, start in monitor mode, then tighten it to reject fakes."),
    "infostealer": ("An account linked to you appeared in info-stealer malware logs, so its passwords and login cookies may already be stolen.",
                    "Reset those passwords now, log out all sessions, turn on two-factor, and clean the infected device."),
    "breach_email": ("This email address showed up in a known data breach, so its password may be public.",
                     "Change that password everywhere it was used and turn on two-factor."),
    "cve": ("A known software weakness may affect one of your services.",
            "Confirm the version and install the vendor's update."),
    "cve_kev": ("A weakness that attackers are actively exploiting right now may affect you. This is urgent.",
                "Patch or isolate the affected system immediately, then check it for signs of break-in."),
    "archived_sensitive_file": ("A sensitive file (a backup, config or database dump) was saved in web archives and may still be leaking secrets.",
                                "Remove it, change any passwords or keys it contained, and ask the archive to delete it."),
    "archived_docs": ("Old public documents of yours are archived online and may reveal internal information.",
                      "Review them and remove hidden metadata before publishing documents."),
    "email_pattern": ("Your email naming style (like first.last@) is easy to guess, which makes phishing easier.",
                      "Expect targeted phishing, enforce two-factor, and train staff to spot it."),
    "doc_metadata": ("A published document carries hidden author and software details that attackers can use.",
                     "Strip metadata out of files before you publish them."),
    "ransomware_claim": ("A ransomware group publicly claims to have hit your organisation. It may be real or recycled from an old leak.",
                         "Verify internally, start incident response, and do NOT download the leaked data."),
    "onion_mention": ("Your name was mentioned in a dark-web page title (the title only, not the page contents).",
                      "Have an analyst review the titles and watch for new mentions."),
    "nuclei": ("An automated security check flagged a specific issue on your service.",
               "Apply the fix it points to and run the check again to confirm it is closed."),
    "tls_weak": ("Your site still allows old, weak encryption that a modern attacker could break.",
                 "Turn off the old TLS versions and allow only TLS 1.2 and 1.3."),
    "cert_issue": ("There is a problem with your site's HTTPS certificate (wrong name or about to expire).",
                   "Install a valid certificate for the exact hostname and set it to auto-renew."),
    "headers_missing": ("Your site is missing security headers that protect your visitors' browsers.",
                        "Add the recommended security headers in your web server or proxy settings."),
    "no_https": ("Your site serves pages over plain HTTP, so data can be read while it travels.",
                 "Redirect everything to HTTPS and then turn on HSTS."),
    "cookie_flags": ("Your login cookies are not fully protected, which can help someone hijack an account.",
                     "Set the Secure, HttpOnly and SameSite flags on your session cookies."),
    "info_disclosure": ("Your server reveals its exact software version, which helps attackers find a matching exploit.",
                        "Hide the version banner in your server configuration."),
    "ftp_anon": ("Anonymous FTP is open, so anyone can read files without logging in.",
                 "Disable anonymous FTP and switch to SFTP."),
    "smb_signing": ("A Windows file-sharing service (SMB) is exposed or misconfigured, which is risky if it faces the internet.",
                    "Require SMB signing and never expose SMB to the internet."),
    "ssh_password": ("Remote server login (SSH) accepts passwords, which attackers can try to brute-force.",
                     "Switch to key-based login and add rate-limiting such as fail2ban."),
    "waf_missing": ("There is no web firewall in front of your site to block common web attacks.",
                    "Put a WAF (for example Cloudflare) in front of the site, and keep fixing the code as well."),
    "waf_partial": ("Your web firewall blocks some attack types but not all of them.",
                    "Turn on the missing rule groups and test again."),
    "gap": ("We could not fully check this because a source did not answer. It is a coverage gap, not a clean result.",
            "Re-run later or add another source, and note it as a limitation."),
    "info": ("This is background information, not a problem.", "No action needed."),
}


def plain_for(category: str | None) -> tuple[str, str]:
    """(what it is & why it matters, what to do) in everyday language for the end-user report."""
    return PLAIN.get(category or "info", PLAIN["info"])
