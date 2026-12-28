"""Authorised engagement - the second way to unlock ACTIVE checks (for a domain we do NOT own).

Like a real penetration-test contract:
  * the requester uploads the SIGNED authorisation letter (PDF/image) + approver name/organisation,
    the allowed scope and a time window;
  * the letter is stored under its SHA-256 (tamper evidence) and never shown publicly;
  * an ADMIN who is NOT the requester must approve it (four-eyes principle);
  * active checks are allowed only for that user, that domain, and only inside the time window.
"""
from datetime import datetime, timezone

from fastapi import HTTPException

from . import db
from .config import DATA_DIR
from .evidence import sha256

LETTER_DIR = DATA_DIR / "letters"
LETTER_TYPES = {".pdf", ".png", ".jpg", ".jpeg"}
MAX_WINDOW_DAYS = 31


def _parse(s: str) -> datetime:
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"Bad date: {s}")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _fmt(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def create(user_id, domain, approver_name, approver_org, scope_note, starts_at, ends_at, filename, data) -> dict:
    start, end = _parse(starts_at), _parse(ends_at)
    if end <= start:
        raise HTTPException(400, "The window must end after it starts.")
    if (end - start).days > MAX_WINDOW_DAYS:
        raise HTTPException(400, f"Maximum window is {MAX_WINDOW_DAYS} days.")
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in LETTER_TYPES:
        raise HTTPException(400, "Letter must be a PDF or an image (PNG/JPG).")
    if not data or len(data) > 5 * 1024 * 1024:
        raise HTTPException(400, "Letter must be between 1 byte and 5 MB.")
    if not approver_name.strip() or not scope_note.strip():
        raise HTTPException(400, "Approver name and scope are required.")
    h = sha256(data)
    LETTER_DIR.mkdir(parents=True, exist_ok=True)
    (LETTER_DIR / f"{h}{ext}").write_bytes(data)          # stored by hash: a changed file = a different name
    eid = db.execute(
        "INSERT INTO engagements(user_id, domain, approver_name, approver_org, scope_note, starts_at, ends_at, "
        "letter_name, letter_sha256, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (user_id, domain, approver_name.strip(), approver_org.strip(), scope_note.strip(), _fmt(start), _fmt(end),
         f"{h}{ext}", h, "pending", db.now()))
    return {"id": eid, "letter_sha256": h, "status": "pending"}


def review(eid: int, reviewer: dict, approve: bool, note: str) -> dict:
    e = db.one("SELECT * FROM engagements WHERE id=?", (eid,))
    if not e:
        raise HTTPException(404, "Engagement not found")
    if e["user_id"] == reviewer["id"]:
        raise HTTPException(403, "Four-eyes rule: you cannot approve your own engagement. Another admin must review it.")
    if e["status"] != "pending":
        raise HTTPException(400, f"Already {e['status']}.")
    # Integrity check: the stored letter must still match the hash recorded at upload.
    if sha256((LETTER_DIR / e["letter_name"]).read_bytes()) != e["letter_sha256"]:
        raise HTTPException(409, "Letter file was modified after upload (hash mismatch).")
    status = "approved" if approve else "rejected"
    db.execute("UPDATE engagements SET status=?, reviewed_by=?, reviewed_at=?, review_note=? WHERE id=?",
               (status, reviewer["id"], db.now(), note, eid))
    return {"id": eid, "status": status}


def active_window(user_id: int | None, domain: str):
    """Return the approved engagement that covers NOW for this user and domain, or None."""
    if user_id is None:
        return None
    now = db.now()
    return db.one("SELECT * FROM engagements WHERE user_id=? AND domain=? AND status='approved' "
                  "AND starts_at<=? AND ends_at>=? ORDER BY id DESC LIMIT 1", (user_id, domain, now, now))
