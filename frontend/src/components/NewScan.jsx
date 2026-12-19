import { useState } from "react";
import { api } from "../api.js";

export default function NewScan({ onStarted, user }) {
  const [domain, setDomain] = useState("");
  const [mode, setMode] = useState("passive");
  const [emails, setEmails] = useState("");
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [auth, setAuth] = useState({ approved_by: "", reference: "" });
  const notApproved = error.includes("not on the approved list");

  // Admin shortcut: record the written authorisation right here, then start the PASSIVE scan.
  async function authorizeAndScan(e) {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/api/scope/authorize", { method: "POST", body: { domain, ...auth, note: "recorded from the scan bar" } });
      setAuth({ approved_by: "", reference: "" });
      setMode("passive");
      const r = await api("/api/scans", { method: "POST",
        body: { domain, mode: "passive", emails: emails.split(/[\s,;]+/).filter(Boolean) } });
      setError(""); onStarted(r.id); setDomain("");
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }

  async function start(e) {
    e.preventDefault();
    setError(""); setBusy(true);
    try {
      const r = await api("/api/scans", { method: "POST",
        body: { domain, mode, emails: emails.split(/[\s,;]+/).filter(Boolean) } });
      onStarted(r.id);
      setDomain("");
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }

  return (
    <form className="newscan" onSubmit={start}>
      <div className="searchrow">
        <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="Scan an approved or verified domain… (try unseen.test)" required />
        <select value={mode} onChange={(e) => setMode(e.target.value)}>
          <option value="passive">Passive OSINT</option>
          <option value="active">Passive + Active (verified owner / lab)</option>
        </select>
        <button type="button" className="ghost" onClick={() => setMore(!more)}>Emails</button>
        <button disabled={busy}>{busy ? "Starting…" : "Scan"}</button>
      </div>
      {more && <input className="emails" value={emails} onChange={(e) => setEmails(e.target.value)}
        placeholder="Emails supplied by the organisation to check in breaches (comma separated)" />}
      {error && <div className="blocked"><b>⛨ Scope Gate:</b> {error}</div>}
      {notApproved && user?.role === "admin" && (
        <div className="panel" style={{ marginTop: 8 }}>
          <b>Record written authorisation for {domain} (passive only)</b>
          <p className="dim">Who approved it, and where is the proof (email, sheet, instructor's brief + date). Logged in the scope log.</p>
          <div className="row">
            <input value={auth.approved_by} onChange={(e) => setAuth({ ...auth, approved_by: e.target.value })} placeholder="Approved by (name of the approver)" />
            <input value={auth.reference} onChange={(e) => setAuth({ ...auth, reference: e.target.value })} placeholder="Reference (e.g. demo brief, 19 Dec 2026)" />
            <button type="button" disabled={busy || !auth.approved_by.trim() || !auth.reference.trim()} onClick={authorizeAndScan}>Authorise &amp; scan passive</button>
          </div>
        </div>)}
    </form>
  );
}
