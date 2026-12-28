import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import Eye from "../components/Eye.jsx";
import { ago, grade } from "../components/ui.jsx";
import About from "./About.jsx";
import Login from "./Login.jsx";

// Home page for everyone: the scan box sits in the pupil of the eye.
// Visitors get the explanation below it. Signed-in users get their scans first, then the explanation.
export default function Home({ user, signIn, onLogin, open, go }) {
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
  const [leaving, setLeaving] = useState(false);       // the pupil covers the page, then the scan opens
  const input = useRef(null);

  // The visitor typed something before signing in: start that scan once, right after sign-in.
  useEffect(() => {
    if (user && pending) { sessionStorage.removeItem("unseen_pending_scan"); start(null, "passive"); }
  }, [user]);

  useEffect(() => {
    if (!user) return;
    const load = () => api("/api/scans").then(setScans).catch(() => setScans([]));
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [user]);

  const isEmail = kind === "email";
  // Each mode accepts only its own input, so the right checks run.
  const wrongInput = () => isEmail ? (!domain.includes("@") && "This looks like a domain. Choose Domain to scan a domain.")
                                   : (domain.includes("@") && "This looks like an email. Choose Email to check an email address.");
  const emailList = () => emails.split(/[\s,;]+/).filter(Boolean);
  async function start(e, m = mode) {
    e?.preventDefault();
    const bad = wrongInput();
    if (bad) { setError(bad); return; }
    setError("");
    if (!user) { sessionStorage.setItem("unseen_pending_scan", domain.trim()); go("/app"); return; }   // sign in first
    setBusy(true);
    try {
      // Email = single email check (passive lookups only); Domain = passive or active domain scan.
      const r = isEmail
        ? await api("/api/email-check", { method: "POST", body: { email: domain.trim() } })
        : await api("/api/scans", { method: "POST", body: { domain, mode: m, emails: emailList() } });
      setLeaving(true);
      setTimeout(() => open(r.id), 450);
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

  const askLogin = !user && signIn;
  const pick = (k) => { setKind(k); setError(""); };
  const toTop = () => { window.scrollTo({ top: 0, behavior: "smooth" }); input.current?.focus({ preventScroll: true }); };

  return (
    <>
      <Eye big covered={leaving} className={user ? "short" : ""}>
        {askLogin ? <Login pending={pending} onLogin={onLogin} back={() => { sessionStorage.removeItem("unseen_pending_scan"); go("/"); }} /> : (
          <div className="ask">
            <h1>See the unseen.</h1>
            <p>{user ? "Who do you want to look at?" : "Find out what a stranger can already see about you, and what to fix first."}</p>
            <div className="kinds">
              <button type="button" className={isEmail ? "" : "on"} onClick={() => pick("domain")}>Domain</button>
              <button type="button" className={isEmail ? "on" : ""} onClick={() => pick("email")}>Email</button>
            </div>
            <form className="look" onSubmit={start}>
              <input ref={input} value={domain} onChange={(e) => { setDomain(e.target.value); setError(""); }} placeholder={isEmail ? "you@example.com" : "example.com"}
                aria-label={isEmail ? "Email" : "Domain"} autoCapitalize="none" spellCheck="false" required />
              <button disabled={busy}>{busy ? <span className="spin" /> : "Look"}</button>
            </form>
            {error ? <p className="bad" role="alert">{error}</p> : (
              <p className="fine">{isEmail ? "You see how many known breaches it is in. Details are only for its owner."
                : user ? <>
                  <label><input type="checkbox" checked={mode === "active"} onChange={(e) => setMode(e.target.checked ? "active" : "passive")} /> Active checks too</label>
                  <button type="button" className="link" onClick={() => setShowEmails(!showEmails)}>{showEmails ? "Hide emails" : "Add emails"}</button></>
                : "We only read public sources. Nothing is sent to the site."}</p>)}
            {user && !isEmail && mode === "active" && !error && <p className="fine">Only for a domain you proved is yours, or our practice domain.{user.role === "admin" && <> The admin can also use the <a href="/app/scope">active sites on the Scope page</a>.</>}</p>}
            {showEmails && !isEmail && <input value={emails} onChange={(e) => setEmails(e.target.value)} aria-label="Emails to check" placeholder="Emails on a domain you proved is yours" />}
          </div>)}
      </Eye>

      {user && (
        <div className="wrap scans">
          {notApproved && user?.role === "admin" && (
            <div className="panel">
              <h3>Record written authorisation <small>passive only · saved in the scope log</small></h3>
              <div className="row">
                <input value={auth.approved_by} onChange={(e) => setAuth({ ...auth, approved_by: e.target.value })} placeholder="Approved by" />
                <input value={auth.reference} onChange={(e) => setAuth({ ...auth, reference: e.target.value })} placeholder="Reference, e.g. signed letter 19 Dec" />
                <button disabled={busy || !auth.approved_by.trim() || !auth.reference.trim()} onClick={authorize}>Authorise &amp; scan</button>
              </div>
            </div>
          )}

          {notApproved && user?.role !== "admin" && (
            <form className="panel" onSubmit={request}>
              <h3>Request approval <small>the admin answers · passive scans only</small></h3>
              <div className="row">
                <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why, and who gave you permission?" aria-label="Reason" minLength={5} maxLength={300} required />
                <button disabled={busy}>Request approval</button>
              </div>
            </form>
          )}

          <h2>Your scans</h2>
          {scans === null ? null : scans.length === 0 ? (
            <div className="empty">No scans yet. Try <span className="mono">unseen.test</span> to see a full example.</div>
          ) : scans.map((s) => {
            const running = s.status !== "done";
            const score = running ? s.status.replace("running: ", "looking at ").replace("_", " ") : s.score == null ? "not graded" : `${s.incomplete ? "at least " : ""}${s.score} of 100`;
            return (
              <button key={s.id} className="scanrow" onClick={() => open(s.id)}>
                <span className={`mini ${running ? "gR" : "g" + grade(s.score)}`}>{running ? <span className="spin" /> : s.score == null ? "?" : grade(s.score)}</span>
                <span className="mono">{s.mode === "email" ? `•••@${s.domain}` : s.domain}</span>
                <span className="t2">{score}</span>
                <span className="t2">{s.mode === "email" ? "Email" : s.mode === "active" ? "Passive and active" : "Passive"}</span>
                <span className="t2">{ago(s.started_at)}</span>
              </button>);
          })}
        </div>)}
      <About onStart={toTop} />
    </>
  );
}
