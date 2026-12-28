import { useEffect, useState } from "react";
import { api } from "../api.js";
import { ago } from "../components/ui.jsx";

function Team({ user }) {
  const [users, setUsers] = useState([]);
  const [f, setF] = useState({ username: "", password: "" });
  const [msg, setMsg] = useState("");
  const [email, setEmail] = useState("");
  const [passwords, setPasswords] = useState(false);     // false = the server accepts Google sign-in only
  const load = () => api("/api/users").then(setUsers).catch(() => {});
  useEffect(() => { load(); api("/api/health").then((h) => setPasswords(h.password_login)).catch(() => {}); }, []);
  if (user.role !== "admin") return null;
  const invite = async (e) => {
    e.preventDefault();
    try { await api("/api/users/invite", { method: "POST", body: { email } }); setEmail(""); setMsg("Added. They can now continue with Google."); load(); }
    catch (err) { setMsg(err.message); }
  };
  const add = async (e) => {
    e.preventDefault();
    try { await api("/api/auth/register", { method: "POST", body: f }); setF({ username: "", password: "" }); setMsg("User added."); load(); }
    catch (err) { setMsg(err.message); }
  };
  const role = (u, to) => api(`/api/users/${u.id}/role`, { method: "POST", body: { role: to } }).then(load).catch((e) => setMsg(e.message));
  return (
    <div className="panel">
      <h3>Users <small>everyone who signed up and what they scanned · a second admin is needed to approve engagements</small></h3>
      <form className="row" onSubmit={invite}>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="teammate@gmail.com" required />
        <button>Add Google user</button>
      </form>
      {passwords && <details><summary>Add a username + password account instead</summary>
      <form className="row" style={{ marginTop: 10 }} onSubmit={add}>
        <input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} placeholder="username" required />
        <input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} placeholder="password (10+ chars)" minLength={10} required />
        <button className="ghost">Add user</button>
      </form></details>}
      {msg && <p className="note">{msg}</p>}
      <table style={{ marginTop: 10 }}><tbody>{users.map((u) => (
        <tr key={u.id}><td className="mono">{u.email || u.username}</td><td><span className={`pill ${u.role === "admin" ? "High" : u.role === "blocked" ? "Critical" : "Low"}`}>{u.role}</span></td><td className="t3 small">joined {ago(u.created_at)}{u.last_login ? ` · seen ${ago(u.last_login)}` : ""}</td>
          <td className="small">{u.scans} scans{u.blocked ? ` · ${u.blocked} blocked` : ""}{u.last_domain ? <> · last <span className="mono">{u.last_domain}</span></> : ""}</td>
          <td>{u.id !== user.id && <>
            {u.role !== "blocked" && <button className="small ghost" onClick={() => role(u, u.role === "admin" ? "user" : "admin")}>{u.role === "admin" ? "Make user" : "Make admin"}</button>}{" "}
            {u.role !== "admin" && <button className="small ghost" onClick={() => role(u, u.role === "blocked" ? "user" : "blocked")}>{u.role === "blocked" ? "Unblock" : "Block"}</button>}</>}</td></tr>))}
      </tbody></table>
    </div>
  );
}

function ApiKeys({ user }) {
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  if (user.role !== "admin") return null;
  const test = async () => {
    setBusy(true); setMsg("");
    try { setRes(await api("/api/keys/test", { method: "POST" })); } catch (e) { setMsg(e.message); }
    setBusy(false);
  };
  const pill = { ok: "Low", error: "Critical", missing: "Medium" };
  return (
    <div className="panel">
      <h3>API keys <small>admin · one live test call per key in .env · the keys are never shown</small></h3>
      <button onClick={test} disabled={busy}>{busy ? "Testing..." : "Test API keys"}</button>
      {msg && <p className="note">{msg}</p>}
      {res && <table style={{ marginTop: 10 }}><tbody>{res.map((r) => (
        <tr key={r.source}><td>{r.source}</td><td><span className={`pill ${pill[r.status]}`}>{r.status === "ok" ? "✓ works" : r.status === "error" ? "✗ error" : "not set"}</span></td>
          <td className="dim">{r.detail}</td></tr>))}</tbody></table>}
    </div>
  );
}

// Admin: every source the scan uses, its limit, our usage and whether it works now.
function ApiUsage({ user }) {
  const [rows, setRows] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const load = async (check) => {
    setBusy(check); setMsg("");
    try { setRows(await api("/api/sources/usage" + (check ? "?check=true" : ""))); } catch (e) { setMsg(e.message); }
    setBusy(false);
  };
  useEffect(() => { if (user.role === "admin") load(false); }, []);
  if (user.role !== "admin") return null;
  const pill = { ok: ["Low", "✓ works"], error: ["Critical", "✗ problem"], missing: ["Medium", "no key"], unknown: ["", "not checked"] };
  const down = rows ? rows.filter((r) => r.status === "error").length : 0;
  return (
    <div className="panel">
      <h3>API limits and health <small>admin · a full scan needs every source working</small></h3>
      <button onClick={() => load(true)} disabled={busy}>{busy ? "Checking..." : "Check all sources now"}</button>
      {msg && <p className="note">{msg}</p>}
      {rows && rows.some((r) => r.status !== "unknown") && <p className="note">{down ? `${down} source(s) need attention.` : "All checked sources work."}</p>}
      {rows && <div style={{ overflowX: "auto" }}><table style={{ marginTop: 10 }}>
        <thead><tr><th>Source</th><th>Status</th><th>Limit</th><th>Our calls</th><th>Live quota / last check</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.source}><td>{r.source}{r.key && <div className="t3 small">key {r.key}</div>}</td>
            <td><span className={`pill ${pill[r.status][0]}`}>{pill[r.status][1]}</span></td>
            <td className="small">{r.limit}</td>
            <td className="small">{r.used_today} today · {r.used_month} this month<div className="t3 small">last: {r.last}</div></td>
            <td className="dim small">{r.detail || "-"}</td></tr>))}</tbody></table></div>}
    </div>
  );
}

export default function Settings({ user }) {
  return (
    <div className="wrap">
      <h1>Settings</h1>
      <p className="sub">{user.email || user.username} · {user.role}</p>
      {user.role !== "admin" && <div className="empty" style={{ marginTop: 24 }}>Team and API keys are managed by the admin.</div>}
      <Team user={user} />
      <ApiKeys user={user} />
      <ApiUsage user={user} />
    </div>
  );
}
