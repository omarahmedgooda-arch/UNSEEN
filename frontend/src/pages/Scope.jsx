import { useEffect, useState } from "react";
import { api } from "../api.js";

const STATE_LABEL = { pending: ["PENDING", "Medium"], verified: ["VERIFIED", "Low"], "token-expired": ["TOKEN EXPIRED", "Critical"],
  "proof-expired": ["PROOF EXPIRED", "Critical"] };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function Copy({ text }) {
  const [done, setDone] = useState(false);
  return <button type="button" className="small ghost" onClick={() => { navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}>{done ? "Copied ✓" : "Copy"}</button>;
}

// Live verification with a step-by-step animation of the REAL checks returned by the server.
function VerifyRun({ domain, onDone }) {
  const [steps, setSteps] = useState([]);
  const [phase, setPhase] = useState("idle");      // idle | running | done
  const [result, setResult] = useState(null);
  const planned = ["DNS TXT @ Cloudflare (1.1.1.1)", "DNS TXT @ Google (8.8.8.8)", "DNS TXT @ Quad9 (9.9.9.9)", "DNS quorum (2 of 3)", "HTTPS .well-known file (if DNS fails)"];

  async function run() {
    setPhase("running"); setSteps([]); setResult(null);
    let r;
    try { r = await api("/api/ownership/check", { method: "POST", body: { domain } }); }
    catch (err) { r = { verified: false, reason: err.message, steps: [] }; }
    for (let i = 0; i < r.steps.length; i++) {          // reveal one real step at a time
      await sleep(650);
      setSteps(r.steps.slice(0, i + 1));
    }
    await sleep(400);
    setResult(r); setPhase("done"); onDone();
  }

  return (
    <div className="vrun">
      <button onClick={run} disabled={phase === "running"}>{phase === "running" ? "Verifying live…" : "Verify now"}</button>
      {phase !== "idle" && (
        <ul className="steps">
          {(phase === "running" ? planned : steps.map((s) => s.check)).map((label, i) => {
            const s = steps[i];
            if (phase === "done" && !s) return null;
            return (
              <li key={i} className={s ? (s.ok ? "ok" : "bad") : (i === steps.length ? "now" : "wait")}>
                <span className="dot">{s ? (s.ok ? "✓" : "✗") : i === steps.length ? <span className="spin" /> : "•"}</span>
                <span className="slabel">{s ? s.check : label}</span>
                {s && <span className="sres">{s.result}{s.ms ? ` · ${s.ms} ms` : ""}{s.ttl ? ` · TTL ${s.ttl}` : ""}</span>}
              </li>
            );
          })}
        </ul>
      )}
      {result && (
        <div className={`verdict ${result.verified ? "ok" : "bad"}`}>
          <b>{result.verified ? `✓ Ownership proven via ${result.method.toUpperCase()}` : "✗ Not verified"}</b>
          <span>{result.reason}</span>
          {result.sha256 && <span className="hash">Evidence SHA-256: {result.sha256}</span>}
        </div>
      )}
    </div>
  );
}

export function DomainCard({ v, reload }) {
  const [tab, setTab] = useState("dns");
  const [label, cls] = STATE_LABEL[v.state] || ["?", "Medium"];
  const i = v.instructions;
  const renew = () => api("/api/ownership/start", { method: "POST", body: { domain: v.domain, renew: true } }).then(reload);
  const revoke = () => api(`/api/ownership/${v.domain}`, { method: "DELETE" }).then(reload);
  return (
    <div className="verify">
      <div className="vhead">
        <b>{v.domain}</b><span className={`pill ${cls}`}>{label}{v.method ? ` · ${v.method.toUpperCase()}` : ""}</span>
        <span className="dim small">
          {v.state === "verified" && `Active unlocked until ${v.valid_until} · re-checked live before every active scan`}
          {v.state === "pending" && `Token expires ${v.token_expires}`}
        </span>
        <span className="grow" />
        {(v.state === "token-expired" || v.state === "proof-expired") && <button className="small" onClick={renew}>New token</button>}
        <button className="small ghost" onClick={revoke}>Remove</button>
      </div>
      {v.state !== "verified" && v.state !== "token-expired" && (
        <>
          <div className="tabs2">
            <button className={tab === "dns" ? "on" : ""} onClick={() => setTab("dns")}>Option 1 · DNS TXT record</button>
            <button className={tab === "file" ? "on" : ""} onClick={() => setTab("file")}>Option 2 · File on website</button>
          </div>
          {tab === "dns" ? (
            <div className="instr">
              <p className="dim">In your DNS provider (Cloudflare, Namecheap, GoDaddy…) add this record, then press Verify. DNS may need a few minutes.</p>
              <table><tbody>
                <tr><th>Type</th><td><code>TXT</code></td><td /></tr>
                <tr><th>Name / Host</th><td><code>{i.dns.name}</code></td><td><Copy text={i.dns.name} /></td></tr>
                <tr><th>Value</th><td><code>{i.dns.value}</code></td><td><Copy text={i.dns.value} /></td></tr>
              </tbody></table>
            </div>
          ) : (
            <div className="instr">
              <p className="dim">Upload a text file to your web server. It must be served over valid HTTPS, without redirects.</p>
              <table><tbody>
                <tr><th>URL</th><td><code>{i.file.url}</code></td><td><Copy text={i.file.url} /></td></tr>
                <tr><th>Content</th><td><code>{i.file.content}</code></td><td><Copy text={i.file.content} /></td></tr>
              </tbody></table>
            </div>
          )}
        </>
      )}
      {v.state !== "token-expired" && <VerifyRun domain={v.domain} onDone={reload} />}
      {v.attempts?.length > 0 && (
        <details><summary>Verification history ({v.attempts.length})</summary>
          <table><tbody>{v.attempts.map((a, k) => (
            <tr key={k}><td>{a.ts}</td><td>{a.reason}</td><td className={a.verified ? "green" : "red"}>{a.verified ? `VERIFIED (${a.method})` : "FAILED"}</td>
              <td className="hash">{a.sha256}</td></tr>))}</tbody></table>
        </details>
      )}
    </div>
  );
}

function Ownership({ data, reload }) {
  const [domain, setDomain] = useState("");
  const [msg, setMsg] = useState("");
  const start = async (e) => {
    e.preventDefault(); setMsg("");
    try { await api("/api/ownership/start", { method: "POST", body: { domain } }); setDomain(""); reload(); }
    catch (err) { setMsg(err.message); }
  };
  return (
    <div className="panel">
      <h3>Prove domain ownership <small>live DNS / HTTPS check · unlocks Active checks (Nmap/Nuclei) for your own domain</small></h3>
      <form className="row" onSubmit={start}>
        <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="yourdomain.com" required />
        <button>Get verification token</button>
      </form>
      {msg && <p className="note">{msg}</p>}
      {data.verifications.map((v) => <DomainCard key={v.domain} v={v} reload={reload} />)}
    </div>
  );
}

function Engagements({ user }) {
  const empty = { domain: "", approver_name: "", approver_org: "", scope_note: "", starts_at: "", ends_at: "" };
  const [form, setForm] = useState(empty);
  const [file, setFile] = useState(null);
  const [list, setList] = useState([]);
  const [msg, setMsg] = useState("");
  const load = () => api("/api/engagements").then(setList);
  useEffect(() => { load(); }, []);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  async function submit(e) {
    e.preventDefault(); setMsg("");
    const fd = new FormData();
    Object.entries(form).forEach(([k, v]) => fd.append(k, v));
    fd.append("letter", file);
    try {
      const r = await api("/api/engagements", { method: "POST", body: fd });
      setMsg(`Request #${r.id} submitted. Letter SHA-256 ${r.letter_sha256}. Another admin must approve it.`);
      setForm(empty); setFile(null); e.target.reset(); load();
    } catch (err) { setMsg(err.message); }
  }
  async function review(id, approve) {
    const note = approve ? "Letter, signature, scope and window checked" : "Rejected";
    try { await api(`/api/engagements/${id}/review`, { method: "POST", body: { approve, note } }); load(); }
    catch (err) { setMsg(err.message); }
  }

  return (
    <div className="panel">
      <h3>Authorised engagement <small>signed letter from the domain owner · approved by a second admin · active only inside the window</small></h3>
      <form onSubmit={submit}>
        <div className="row">
          <input value={form.domain} onChange={set("domain")} placeholder="client domain" required />
          <input value={form.approver_name} onChange={set("approver_name")} placeholder="Signed by (name)" required />
          <input value={form.approver_org} onChange={set("approver_org")} placeholder="Organisation / role" />
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <input value={form.scope_note} onChange={set("scope_note")} placeholder="Allowed scope (hosts, ports, no DoS…)" required />
          <label className="dim small">From (UTC)<input type="datetime-local" value={form.starts_at} onChange={set("starts_at")} required /></label>
          <label className="dim small">To (UTC)<input type="datetime-local" value={form.ends_at} onChange={set("ends_at")} required /></label>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <label className="dim small">Signed letter (PDF/PNG/JPG, max 5 MB) <input type="file" accept=".pdf,.png,.jpg,.jpeg" onChange={(e) => setFile(e.target.files[0])} required /></label>
          <span className="grow" /><button>Submit for approval</button>
        </div>
      </form>
      {msg && <p className="note">{msg}</p>}
      {list.length > 0 && (
        <table style={{ marginTop: 12 }}>
          <thead><tr><th>#</th><th>Domain</th><th>Signed by</th><th>Scope</th><th>Window (UTC)</th><th>Status</th><th>Letter</th><th /></tr></thead>
          <tbody>{list.map((e) => (
            <tr key={e.id}>
              <td>{e.id}</td><td>{e.domain}<div className="dim small">by {e.requester}</div></td>
              <td>{e.approver_name}<div className="dim small">{e.approver_org}</div></td><td>{e.scope_note}</td>
              <td className="small">{e.starts_at}<br />{e.ends_at}</td>
              <td><span className={`pill ${e.status === "approved" ? "Low" : e.status === "rejected" ? "Critical" : "Medium"}`}>{e.status.toUpperCase()}</span>
                {e.live && <div className="green small">● ACTIVE NOW</div>}
                {e.reviewer && <div className="dim small">by {e.reviewer}</div>}</td>
              <td><a href={`/api/engagements/${e.id}/letter`} target="_blank" rel="noreferrer">open</a><div className="hash">{e.letter_sha256}</div></td>
              <td>{user.role === "admin" && e.status === "pending" && e.requester !== user.username && (
                <><button className="small" onClick={() => review(e.id, true)}>Approve</button>{" "}
                  <button className="small ghost" onClick={() => review(e.id, false)}>Reject</button></>)}</td>
            </tr>))}
          </tbody>
        </table>
      )}
    </div>
  );
}

// Admin only: a site whose policy (or owner) allows automated scans. No second approval: the admin read the policy.
function AddSite({ reload }) {
  const empty = { site: "", policy: "", max_per_min: 60, policy_read: false };
  const [form, setForm] = useState(empty);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  async function save(e) {
    e.preventDefault(); setMsg(""); setBusy(true);
    try {
      const r = await api("/api/scope/sites", { method: "POST", body: { ...form, max_per_min: Number(form.max_per_min) } });
      setMsg(`${r.host} added. Scan ${r.domain} with Active from the home page.`); setForm(empty); reload();
    } catch (err) { setMsg(err.message); }
    setBusy(false);
  }
  return (
    <form className="panel" onSubmit={save}>
      <h3>Add a site for active scans <small>admin only · light, rate-limited checks on this exact host</small></h3>
      <div className="row">
        <input value={form.site} onChange={set("site")} placeholder="www.example.com" aria-label="Site" required />
        <input value={form.policy} onChange={set("policy")} placeholder="Policy link (https://…), or who gave written permission and when" aria-label="Policy or permission" maxLength={300} required style={{ flex: 2 }} />
        <label className="dim small">Max requests per minute<input type="number" min="20" max="120" value={form.max_per_min} onChange={set("max_per_min")} required /></label>
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <label className="small" style={{ display: "flex", alignItems: "center", gap: 8 }}><input type="checkbox" style={{ width: "auto", minWidth: 0, flex: "none", margin: 0 }} checked={form.policy_read} onChange={(e) => setForm({ ...form, policy_read: e.target.checked })} required />I read the policy and it allows automated scans of this site.</label>
        <span className="grow" /><button disabled={busy}>Add site</button>
      </div>
      {msg && <p className="note">{msg}</p>}
    </form>
  );
}

export default function Scope({ user }) {
  const [data, setData] = useState({ authorizations: [], log: [], verifications: [], lab_targets: [] });
  const [form, setForm] = useState({ domain: "", approved_by: "", reference: "", note: "" });
  const [msg, setMsg] = useState("");
  const load = () => api("/api/scope").then(setData);
  useEffect(() => { load(); }, []);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const admin = user.role === "admin";
  const removeSite = (d) => api(`/api/scope/sites/${d}`, { method: "DELETE" }).then(load).catch((err) => setMsg(err.message));

  async function save(e) {
    e.preventDefault();
    try {
      await api("/api/scope/authorize", { method: "POST", body: form });
      setMsg(`Written authorisation recorded for ${form.domain} (passive only).`);
      setForm({ domain: "", approved_by: "", reference: "", note: "" });
      load();
    } catch (err) { setMsg(err.message); }
  }

  return (
    <div className="wrap wide">
      <div className="head"><div><h1>Scope</h1>
        <p className="sub">Passive needs written authorisation or proven ownership. Active needs proven ownership, an approved engagement inside its window, an in-scope bug bounty host, or the lab target {data.lab_targets.join(", ")}.</p></div></div>
      {user.role === "admin" && <AddSite reload={load} />}
      <Ownership data={data} reload={load} />
      <Engagements user={user} />
      {user.role === "admin" && (
        <form className="panel" onSubmit={save}>
          <h3>Record written authorisation <small>admin · passive only, e.g. a client's domain</small></h3>
          <div className="row">
            <input value={form.domain} onChange={set("domain")} placeholder="domain" required />
            <input value={form.approved_by} onChange={set("approved_by")} placeholder="Approved by (name of the domain owner)" required />
            <input value={form.reference} onChange={set("reference")} placeholder="Reference (email / date)" required />
            <button>Save</button>
          </div>
          {msg && <p className="note">{msg}</p>}
        </form>
      )}
      <div className="panel">
        <h3>Public bug bounty programmes <small>HackerOne policy = written permission · passive on the domain · active only on the in-scope host, light profile, under the rate limit</small></h3>
        <table><thead><tr><th>Programme</th><th>Domain (passive)</th><th>Active host</th><th>Rate limit</th>{admin && <th>Active on this server</th>}<th>Rule from the policy</th>{admin && <th />}</tr></thead>
          <tbody>{(data.bounty_programs || []).map((p) => (
            <tr key={p.domain}><td>{p.policy.startsWith("https://") ? <a href={p.policy} target="_blank" rel="noreferrer noopener">{p.name}</a> : <>{p.name}<div className="dim small">{p.policy}</div></>}</td><td>{p.domain}</td>
              <td>{p.active_host}</td><td>{p.added ? `${Math.round(p.max_rps * 60)} req/min` : `${p.max_rps} req/s`}</td>
              {admin && <td><span className={`pill ${p.server_active ? "Low" : "Medium"}`}>{p.server_active ? "ADMIN ONLY" : "PASSIVE ONLY"}</span></td>}
              <td>{p.rule}</td>
              {admin && <td>{p.added && <button className="small ghost" onClick={() => removeSite(p.domain)}>Remove</button>}</td>}</tr>))}
          </tbody></table>
      </div>
      <div className="panel">
        <h3>Approved list</h3>
        <table><thead><tr><th>Domain</th><th>Approved by</th><th>Reference</th><th>Date (UTC)</th></tr></thead>
          <tbody>{data.authorizations.map((a) => <tr key={a.id}><td>{a.domain}</td><td>{a.approved_by}</td><td>{a.reference}</td><td>{a.created_at}</td></tr>)}</tbody></table>
      </div>
      <div className="panel">
        <h3>Scope decisions log</h3>
        <table><thead><tr><th>Date (UTC)</th><th>Domain</th><th>Action</th><th>Decision</th><th>Reason</th></tr></thead>
          <tbody>{data.log.map((l) => (
            <tr key={l.id}><td>{l.ts}</td><td>{l.domain}</td><td>{l.action}</td>
              <td className={l.decision === "BLOCKED" || l.decision === "NOT VERIFIED" ? "red" : "green"}>{l.decision}</td><td>{l.reason}</td></tr>))}
          </tbody></table>
      </div>
    </div>
  );
}
