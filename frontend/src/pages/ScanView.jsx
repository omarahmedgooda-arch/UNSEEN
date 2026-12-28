import { useEffect, useState } from "react";
import { api } from "../api.js";
import { FEATURE_NAMES, Finding, bandColor, grade } from "../components/ui.jsx";
import { Ring } from "./Landing.jsx";
import Correlation from "../components/Correlation.jsx";
import Evidence from "./Evidence.jsx";
import { Coverage, CveTable, Dorks, Registration, SOURCES, Upload } from "./Extras.jsx";

const STEPS = ["attack_surface", "email", "vulns", "documents", "darkweb", "lab", "correlate"];
const STEP_LABEL = { ...FEATURE_NAMES, correlate: "Passive ↔ active correlation" };

// While the scan runs: each step with ✓ / spinner, plus a live log of the real queries.
function Live({ scan }) {
  const [qs, setQs] = useState([]);
  useEffect(() => {
    const load = () => api(`/api/scans/${scan.id}/queries`).then(setQs).catch(() => {});
    load();
    const t = setInterval(load, 1500);
    return () => clearInterval(t);
  }, [scan.id]);
  const steps = scan.mode === "email" ? ["email"] : STEPS.filter((s) => scan.mode === "active" || !["lab", "correlate"].includes(s));
  const cur = steps.indexOf(scan.status.replace("running: ", ""));
  return (
    <>
      <div className="progress"><i style={{ width: `${Math.max(5, (cur / steps.length) * 100)}%` }} /></div>
      <ul className="steps">
        {steps.map((s, i) => (
          <li key={s} className={i < cur ? "ok" : i === cur ? "now" : "wait"}>
            <span className="dot">{i < cur ? "✓" : i === cur ? <span className="spin" /> : "·"}</span>{STEP_LABEL[s]}
            <span className="sres">{i < cur ? `${qs.filter((q) => q.feature === s).length} queries` : i === cur ? "running" : ""}</span>
          </li>))}
      </ul>
      <div className="term">
        {qs.slice(-9).map((q) => (
          <div key={q.id}>{q.ts.slice(11, 19)}  <b>{q.source}</b>  <span style={{ color: /^2/.test(q.status) ? "var(--low)" : "var(--high)" }}>{q.status}</span>  {q.url}</div>))}
        <div><span className="cursor" /></div>
      </div>
    </>
  );
}

export default function ScanView({ id, back }) {
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("all");

  const load = () => api(`/api/scans/${id}`).then(setScan).catch((e) => setError(e.message));
  useEffect(() => {
    let t;
    const poll = () => api(`/api/scans/${id}`).then((s) => { setScan(s); if (s.status !== "done") t = setTimeout(poll, 1500); })
      .catch((e) => setError(e.message));
    poll();
    return () => clearTimeout(t);
  }, [id]);

  if (error) return <div className="wrap"><a className="back" onClick={back}>← Scans</a><div className="alert">{error}</div></div>;
  if (!scan) return null;
  const running = scan.status !== "done";
  const r = scan.risk;
  const count = (b) => scan.findings.filter((f) => f.band === b && f.score >= 1).length;
  const areas = Object.keys(FEATURE_NAMES).filter((k) => scan.findings.some((f) => f.feature === k));
  const counted = r?.count_only ? scan.summary?.email : null;   // someone else's email: number of breaches only
  const shown = tab === "all" ? scan.findings : scan.findings.filter((f) => f.feature === tab);

  return (
    <div className="wrap">
      <a className="back" onClick={back}>← Scans</a>
      <div className="head">
        <div>
          <h1 className="mono" style={{ fontSize: 24 }}>{scan.domain}</h1>
          <p className="sub">{scan.mode === "email" ? "Email check" : (scan.mode === "active" ? "Passive + Active" : "Passive")} · {scan.started_at.replace("T", " ").replace("Z", " UTC")}</p>
        </div>
        {!running && (
          <div className="actions">
            <a className="btn ghost" href={`/api/scans/${scan.id}/evidence.zip`}>Evidence ZIP</a>
            <a className="btn" href={`/api/scans/${scan.id}/report.html`} target="_blank" rel="noreferrer">Download report</a>
          </div>)}
      </div>

      {running ? <Live scan={scan} /> : (
        <>
          <div className="score">
            <Ring score={r.graded ? r.score : counted?.breaches ?? "–"} color={r.graded ? bandColor[r.band] : "var(--t3)"} />
            <div>
              <div className="big" style={{ color: r.graded ? bandColor[r.band] : "var(--t2)" }}>
                {counted && counted.breaches != null ? `Found in ${counted.breaches} known breach${counted.breaches === 1 ? "" : "es"}` : !r.missing.length ? `${r.band} risk · Grade ${grade(r.score)}` : r.graded ? `Incomplete scan · at least Grade ${grade(r.score)}` : "Incomplete scan · not graded"}</div>
              <div className="t3 small">{count("Critical")} critical · {count("High")} high · {count("Medium")} medium · {count("Low")} low · {scan.findings.length} findings</div>
              <div className="sevbar">
                {["Critical", "High", "Medium", "Low"].map((b) => count(b) > 0 && <i key={b} style={{ flex: count(b), background: bandColor[b] }} />)}
              </div>
            </div>
          </div>

          {counted && <p className="hint">{counted.why_hidden}</p>}
          {r.missing.length > 0 && <div className="alert"><b>{r.missing.length} source(s) did not answer:</b> {r.missing.join(", ")}.
            This is not a clean result. Run the scan again later.</div>}

          <div className="tabs">
            <button className={tab === "all" ? "on" : ""} onClick={() => setTab("all")}>All<em>{scan.findings.length}</em></button>
            {areas.map((k) => (
              <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
                {FEATURE_NAMES[k]}<em>{scan.findings.filter((f) => f.feature === k).length}</em></button>))}
            <button className={tab === "evidence" ? "on" : ""} onClick={() => setTab("evidence")}>Evidence</button>
          </div>

          {tab !== "all" && tab !== "evidence" && <p className="t3 small" style={{ margin: "12px 0 0" }}>Sources: {SOURCES[tab]}</p>}
          {tab === "attack_surface" && <Registration reg={scan.summary?.attack_surface?.registration} />}
          {tab === "lab" && <><Coverage cov={scan.summary?.lab?.coverage} /><Correlation scan={scan} /></>}
          {tab === "vulns" && <CveTable cves={scan.summary?.vulns?.cves} />}
          {tab === "documents" && <><Upload id={scan.id} reload={load} /><Dorks dorks={scan.summary?.documents?.dorks} /></>}
          {tab === "evidence" ? <Evidence scan={scan} /> : (
            <div style={{ marginTop: 10 }}>
              {shown.length ? shown.map((f, i) => <Finding key={f.id} f={f} i={i} />) : <div className="empty">No findings in this area.</div>}
            </div>)}
        </>
      )}
    </div>
  );
}
