import { useEffect, useState } from "react";
import { api } from "../api.js";
import { ago, grade } from "../components/ui.jsx";

// Main page: scan a domain + recent scans.
export default function Home({ user, open, go }) {
  const pending = sessionStorage.getItem("unseen_pending_scan");   // typed on the landing page before sign-in
  const [domain, setDomain] = useState(new URLSearchParams(window.location.search).get("domain") || pending || "");
  const [mode, setMode] = useState("passive");
  const [kind, setKind] = useState(domain.includes("@") ? "email" : "domain");   // what the user wants to check
  const [emails, setEmails] = useState("");
  const [showEmails, setShowEmails] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [auth, setAuth] = useState({ approved_by: "", reference: "" });
  const [reason, setReason] = useState("");
  const [scans, setScans] = useState(null);

  // Coming from the landing page: start the scan the visitor asked for, once, right after sign-in.
  useEffect(() => {
    if (pending) { sessionStorage.removeItem("unseen_pending_scan"); start(null, "passive"); }
  }, []);

  useEffect(() => {
    const load = () => api("/api/scans").then(setScans).catch(() => setScans([]));
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);

  const isEmail = kind === "email";
  // Each mode accepts only its own input, so the right checks run.
  const wrongInput = () => isEmail ? (!domain.includes("@") && "This looks like a domain. Choose Domain to scan a domain.")
                                   : (domain.includes("@") && "This looks like an email. Choose Email to check an email address.");
  const emailList = () => emails.split(/[\s,;]+/).filter(Boolean);
  async function start(e, m = mode) {
    e?.preventDefault();
    const bad = wrongInput();
    if (bad) { setError(bad); return; }
    setError(""); setBusy(true);
    try {
      // Email = single email check (passive lookups only); Domain = passive or active domain scan.
      const r = isEmail
        ? await api("/api/email-check", { method: "POST", body: { email: domain.trim() } })
        : await api("/api/scans", { method: "POST", body: { domain, mode: m, emails: emailList() } });
      open(r.id);
    }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  // Admin shortcut: record the written authorisation here, then start the passive scan.
  async function authorize() {
    setBusy(true);
    try {
      await api("/api/scope/authorize", { method: "POST", body: { domain, ...auth, note: "recorded from the scan page" } });
      setMode("passive"); await start(null, "passive");
    } catch (err) { setError(err.message); setBusy(false); }
  }
  // Normal user: ask the admin to approve this domain.
  async function request(e) {
    e.preventDefault(); setBusy(true);
    try { await api("/api/requests", { method: "POST", body: { domain, reason } }); go("/app/requests"); }
    catch (err) { setError(err.message); setBusy(false); }
  }
  const notApproved = error.includes("not on the approved list");

  return (
    <div className="wrap">
      <h1>Scan a domain or an email</h1>
      <p className="sub">See what the internet can see about it.</p>
      <div className="seg kind">
        <button type="button" className={!isEmail ? "on" : ""} onClick={() => { setKind("domain"); setError(""); }}>Domain</button>
        <button type="button" className={isEmail ? "on" : ""} onClick={() => { setKind("email"); setError(""); }}>Email</button>
      </div>
      <form className="scanbar" onSubmit={start}>
        <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder={isEmail ? "you@example.com" : "example.com"}
          type={isEmail ? "email" : "text"} required autoFocus />
        {!isEmail && <div className="seg">
          <button type="button" className={mode === "passive" ? "on" : ""} onClick={() => setMode("passive")}>Passive</button>
          <button type="button" className={mode === "active" ? "on" : ""} onClick={() => setMode("active")}>Active</button>
        </div>}
        <button disabled={busy}>{busy ? <span className="spin" /> : "Scan"}</button>
      </form>
      <p className="hint">
        {isEmail ? "Any email: we show only how many known breaches it is in. Full details only for your own Google email, or a domain you proved is yours." :
          mode === "passive" ? "Passive uses public sources only. Nothing is sent to the target." :
          "Active adds our own port, TLS and protection checks. Only for domains you proved are yours, or the lab target."}
        {!isEmail && mode === "active" && user.role === "admin" && <>{" "}As admin you can also use the <a href="/app/scope">active sites on the Scope page</a>, or add one there.</>}
        {!isEmail && <>{" "}<button className="link small" onClick={() => setShowEmails(!showEmails)}>{showEmails ? "Hide emails" : "+ Emails to check"}</button></>}
      </p>
      {showEmails && <input style={{ marginTop: 6 }} value={emails} onChange={(e) => setEmails(e.target.value)}
        placeholder="Emails on this domain, comma separated. Only for a domain you proved is yours." />}

      {error && <div className="alert">{error}</div>}
      {notApproved && user.role === "admin" && (
        <div className="panel">
          <h3>Record written authorisation <small>passive only · saved in the scope log</small></h3>
          <div className="row">
            <input value={auth.approved_by} onChange={(e) => setAuth({ ...auth, approved_by: e.target.value })} placeholder="Approved by" />
            <input value={auth.reference} onChange={(e) => setAuth({ ...auth, reference: e.target.value })} placeholder="Reference, e.g. email or letter, with its date" />
            <button disabled={busy || !auth.approved_by.trim() || !auth.reference.trim()} onClick={authorize}>Authorise &amp; scan</button>
          </div>
        </div>
      )}

      {notApproved && user.role !== "admin" && (
        <form className="panel" onSubmit={request}>
          <h3>Request approval <small>the admin answers · passive scans only</small></h3>
          <div className="row">
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why, and who gave you permission?" aria-label="Reason" minLength={5} maxLength={300} required />
            <button disabled={busy}>Request approval</button>
          </div>
        </form>
      )}

      <h2>Recent scans</h2>
      {scans === null ? null : scans.length === 0 ? (
        <div className="empty">No scans yet. Try <span className="mono">unseen.test</span> to see a full example.</div>
      ) : scans.map((s, i) => {
        const running = s.status !== "done";
        return (
          <div key={s.id} className="item" style={{ animationDelay: `${Math.min(i, 10) * 40}ms` }} onClick={() => open(s.id)}>
            <div className={`grade ${running ? "gR" : "g" + grade(s.score)}`}>{running ? <span className="spin" /> : grade(s.score)}</div>
            <div>
              <div className="mono">{s.domain}</div>
              <div className="t3 small">{s.mode === "email" ? "Email check" : (s.mode === "active" ? "Passive + Active" : "Passive")} · {running ? s.status.replace("running: ", "running ") : `${s.incomplete ? "incomplete · " : ""}${s.score == null ? "not graded" : `score ${s.score}`}`}</div>
            </div>
            <span className="ml t3 small">{ago(s.started_at)}</span>
          </div>
        );
      })}
    </div>
  );
}
