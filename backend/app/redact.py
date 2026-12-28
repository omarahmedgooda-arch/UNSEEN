"""Personal-data redaction (TC-03). Applied BEFORE anything is stored."""
import re

# The lengths are the limits of a real address (64 @ 255). They also keep the search fast on long text.
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,63})\b")
# International format (+20 100 123 4567) or Egyptian mobile (01001234567). Kept strict so that
# CVE IDs, dates and timestamps are NOT mistaken for phone numbers.
PHONE_RE = re.compile(r"(?<![\w+-])(\+\d{1,3}[\s-]?\(?\d{1,4}\)?(?:[\s-]?\d{2,4}){2,4}|01[0125]\d{8})(?![\w-])")
# Common "person" fields in document metadata / harvested data.
PERSON_FIELD_RE = re.compile(
    r'("?(?:author|creator|lastmodifiedby|last_modified_by|last-modified-by|owner|manager|company_contact)"?\s*[:=]\s*"?)([^",\n}]+)',
    re.IGNORECASE)
ROLE_ADDRESSES = {"info", "admin", "support", "contact", "security", "abuse", "noc", "hostmaster",
                  "postmaster", "webmaster", "sales", "hr", "it", "help", "helpdesk", "office", "noreply",
                  "no-reply", "dmarc", "reports", "privacy"}


def mask_email(local: str, domain: str) -> str:
    if local.lower() in ROLE_ADDRESSES:          # role mailboxes are not personal data
        return f"{local}@{domain}"
    return f"[REDACTED-EMAIL]@{domain}"


def redact_text(text: str) -> tuple[str, int]:
    """Return (redacted_text, number_of_redactions)."""
    if not text:
        return text, 0
    count = 0

    def _email(m):
        nonlocal count
        out = mask_email(m.group(1), m.group(2))
        if out != m.group(0):
            count += 1
        return out

    def _phone(m):
        nonlocal count
        count += 1
        return "[REDACTED-PHONE]"

    def _person(m):
        nonlocal count
        if m.group(2).strip().startswith("[REDACTED"):
            return m.group(0)
        count += 1
        return m.group(1) + "[REDACTED-PERSON]"

    text = EMAIL_RE.sub(_email, text)
    text = PHONE_RE.sub(_phone, text)
    text = PERSON_FIELD_RE.sub(_person, text)
    return text, count


def email_pattern(email: str) -> str:
    """Turn a real address into its naming pattern, e.g. john.smith@x -> first.last@x."""
    local, _, domain = email.partition("@")
    if local.lower() in ROLE_ADDRESSES:
        return f"{local.lower()}@{domain} (role mailbox)"
    # Placeholders use {braces} so the redactor never mistakes a pattern for a real address.
    if "." in local:
        a, b = local.split(".", 1)
        p = ("{f}" if len(a) == 1 else "{first}") + "." + ("{l}" if len(b) == 1 else "{last}")
    elif "_" in local:
        p = "{first}_{last}"
    elif re.search(r"\d", local):
        p = "{name}{digits}"
    elif len(local) <= 8:
        p = "{flast} or {first}"
    else:
        p = "{firstlast}"
    return f"{p}@{domain}"
