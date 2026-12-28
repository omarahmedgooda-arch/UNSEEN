"""Feature 6b - Scan diff (TC-05 repeatability): compare a scan with the previous scan of the same domain.
Findings are matched by their stable key; sources are compared by the SHA-256 of the stored response."""
from . import db


def previous_scan(scan: dict):
    # Email checks are never compared: addresses are masked, so two checks at gmail.com can be two different people.
    if scan.get("mode") == "email":
        return None
    # Only the same user's scans: one user must never see another user's results through the comparison.
    return db.one("SELECT * FROM scans WHERE domain=? AND id<? AND user_id IS ? AND status='done' AND mode!='email' "
                  "ORDER BY id DESC LIMIT 1", (scan["domain"], scan["id"], scan["user_id"]))


def compare(old_id: int, new_id: int) -> dict:
    old = {f["key"]: f for f in db.rows("SELECT * FROM findings WHERE scan_id=?", (old_id,))}
    new = {f["key"]: f for f in db.rows("SELECT * FROM findings WHERE scan_id=?", (new_id,))}
    added = [new[k] for k in sorted(set(new) - set(old))]
    removed = [old[k] for k in sorted(set(old) - set(new))]
    changed = [{"key": k, "old_score": old[k]["score"], "new_score": new[k]["score"], "title": new[k]["title"]}
               for k in sorted(set(old) & set(new)) if old[k]["score"] != new[k]["score"]]

    def qmap(sid):
        m = {}
        for q in db.rows("SELECT source, url, sha256_stored, status FROM queries WHERE scan_id=? ORDER BY id", (sid,)):
            m[(q["source"], q["url"])] = q
        return m
    qo, qn = qmap(old_id), qmap(new_id)
    queries = []
    for k in sorted(set(qo) | set(qn)):
        a, b = qo.get(k), qn.get(k)
        state = ("only in new" if not a else "only in old" if not b else
                 "same data" if a["sha256_stored"] == b["sha256_stored"] else "public data changed")
        queries.append({"source": k[0], "url": k[1], "result": state})
    same = not added and not removed and not changed
    return {"old_scan": old_id, "new_scan": new_id, "added": added, "removed": removed, "changed": changed,
            "unchanged": len(set(old) & set(new)) - len(changed), "queries": queries,
            "verdict": "Same findings (repeatable)." if same else
                       "Findings differ - see list; differences come from changes in public data (query hashes)."}
