import { useEffect, useState } from "react";
import { api } from "../api.js";
import { ago } from "../components/ui.jsx";
import { DomainCard } from "./Scope.jsx";

const STATUS = { pending: ["Medium", "Pending"], approved: ["Low", "Approved"], rejected: ["Critical", "Rejected"], revoked: ["", "Withdrawn"] };

// Domain requests. A user sees their own; the admin sees everyone's and answers with one click.
export default function Requests({ user, go, onChange }) {
  const admin = user.role === "admin";
  const [list, setList] = useState(null);
  const [form, setForm] = useState({ domain: "", reason: "" });
  const [msg, setMsg] = useState(null);            // { ok, text }
  const load = () => api("/api/requests").then((r) => { setList(r); onChange(r); }).catch(() => setList([]));
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, []);

  async function run(action, text) {
    setMsg(null);
    try { await action(); setMsg({ ok: true, text }); } catch (e) { setMsg({ ok: false, text: e.message }); }
    load();
  }
  const send = (e) => {
    e.preventDefault();
    run(async () => { await api("/api/requests", { method: "POST", body: form }); setForm({ domain: "", reason: "" }); },
      "Request sent. The admin's answer will show here.");
  };
  const answer = (r, approve, active = false) => run(() => api(`/api/requests/${r.id}/review`, { method: "POST", body: { approve, active } }),
    active ? `${r.requester} can now run passive scans on ${r.domain}. Active starts after they prove the domain is theirs.`
      : approve ? `${r.requester} can now run passive scans on ${r.domain}.`
      : r.status === "approved" ? `${r.requester} can no longer scan ${r.domain}.` : `Request for ${r.domain} rejected.`);

  return (
    <div className="wrap">
      <h1>{admin ? "Domain requests" : "My requests"}</h1>
      <p className="sub">{admin ? "You choose passive only, or passive + active. Active also needs the user to prove the domain is theirs."
        : "Want to scan a new domain? Ask here. The admin approves it first."}</p>

      {!admin && (
        <form className="panel" onSubmit={send}>
          <h3>Request a domain</h3>
          <div className="row">
            <input value={form.domain} onChange={(e) => setForm({ ...form, domain: e.target.value })} placeholder="example.com" aria-label="Domain" required />
            <input value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="Why, and who gave you permission?" aria-label="Reason" minLength={5} maxLength={300} required />
            <button>Send request</button>
          </div>
        </form>
      )}
      {msg && <div className={`alert ${msg.ok ? "ok" : ""}`}>{msg.text}</div>}

      <h2>{admin ? "All requests" : "Sent"}</h2>
      {list === null ? null : list.length === 0 ? <div className="empty">No requests yet.</div> : list.map((r) => (
        <div key={r.id} className="reqbox">
        <div className="item req">
          <div className="reqmain">
            <div className="mono">{r.domain}</div>
            <div className="t2 small">{r.reason}</div>
            <div className="t3 small">{admin && <>{r.requester} · </>}{ago(r.created_at)}</div>
            {r.status === "approved" && <div className="t3 small">Passive: on · Active: {!r.active ? "off" : r.verified ? "on, domain verified" : "waiting for domain verification"}</div>}
          </div>
          <span className={`pill ${STATUS[r.status][0]}`}>{STATUS[r.status][1]}</span>
          {admin && r.status === "pending" && <>
            <button className="small" onClick={() => answer(r, true)}>Passive only</button>
            <button className="small" onClick={() => answer(r, true, true)}>Passive + Active</button>
            <button className="small ghost" onClick={() => answer(r, false)}>Reject</button>
          </>}
          {admin && r.status === "approved" && <>
            <button className="small ghost" onClick={() => answer(r, true, !r.active)}>{r.active ? "Make passive only" : "Allow active"}</button>
            <button className="small ghost" onClick={() => answer(r, false)}>Withdraw</button>
          </>}
          {!admin && r.status === "approved" && <button className="small" onClick={() => go(`/app?domain=${encodeURIComponent(r.domain)}`)}>Scan</button>}
        </div>
        {r.verification && !r.verified && (r.verification.state === "none"
          ? <button className="small ghost" onClick={() => run(() => api("/api/ownership/start", { method: "POST", body: { domain: r.domain } }), "Add the record below, then press Verify now.")}>Show the verification record</button>
          : <DomainCard v={r.verification} reload={load} />)}
        </div>
      ))}
    </div>
  );
}
