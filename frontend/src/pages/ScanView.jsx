import { useEffect, useState } from "react";
import { api } from "../api.js";
import { AREAS } from "../components/areas.js";
import { LabelledEye } from "../components/Eye.jsx";
import DomainResult from "./DomainResult.jsx";
import EmailResult from "./EmailResult.jsx";
import Technical from "./Technical.jsx";

const STEPS = ["attack_surface", "email", "vulns", "documents", "darkweb", "lab", "correlate"];
const NAME = { ...Object.fromEntries(AREAS.map((a) => [a.id, a.name])), correlate: "Comparing both views" };
const when = (ts) => new Date(ts).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

// While the scan runs the eye is looking: a slice lights up when its area is done. Below it, the real queries as they happen.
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
  const slices = steps.filter((s) => s !== "correlate").map((id, i) => {
    const n = qs.filter((q) => q.feature === id).length;
    return { id, name: NAME[id], dim: i > cur, color: i < cur ? "#8f74db" : i === cur ? "#e4d9ff" : "#2c2547",
      text: i < cur ? `${n} answer${n === 1 ? "" : "s"}` : i === cur ? "Looking now" : "Next" };
  });
  return (
    <div className="looking">
      <LabelledEye slices={slices} label={`Looking, step ${Math.max(cur, 0) + 1} of ${steps.length}`}>
        <strong>{Math.max(cur, 0) + 1} of {steps.length}</strong><span>{cur < 0 ? "Starting" : NAME[steps[cur]]}</span>
      </LabelledEye>
      <p>{scan.mode === "active" ? "Active checks can take several minutes. You can leave this page, the scan goes on." : "You can leave this page, the scan goes on."}</p>
      <div className="term" aria-hidden="true">
        {qs.slice(-7).map((q) => (
          <div key={q.id}>{q.ts.slice(11, 19)}  <b>{q.source}</b>  <span style={{ color: /^2/.test(q.status) ? "var(--low)" : "var(--high)" }}>{q.status}</span>  {q.url}</div>))}
        <div><span className="cursor" /></div>
      </div>
    </div>
  );
}

// One scan. Two views of the same result: Summary (easy words) and Technical details (every finding + evidence).
export default function ScanView({ id, back, open, go }) {
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [view, setView] = useState("summary");

  const load = () => api(`/api/scans/${id}`).then(setScan).catch((e) => setError(e.message));
  useEffect(() => {
    let t;
    setScan(null); setError(""); setView("summary");
    const poll = () => api(`/api/scans/${id}`).then((s) => { setScan(s); if (s.status !== "done") t = setTimeout(poll, 1500); })
      .catch((e) => setError(e.message));
    poll();
    return () => clearTimeout(t);
  }, [id]);

  if (error) return <div className="wrap result"><a className="back" onClick={back}>Back to your scans</a><div className="alert">{error}</div></div>;
  if (!scan) return null;
  const running = scan.status !== "done";
  const isEmail = scan.mode === "email";

  return (
    <div className="wrap result">
      <a className="back" onClick={back}>Back to your scans</a>
      <div className="head">
        <div className="who">
          <h1 className="mono">{isEmail ? `•••@${scan.domain}` : scan.domain}</h1>
          <p className="sub">{isEmail ? "Email check" : scan.mode === "active" ? "Passive and active scan" : "Passive scan"}, {when(scan.started_at)}</p>
        </div>
        {!running && (
          <div className="actions">
            <a className="btn ghost" href={`/api/scans/${scan.id}/evidence.zip`}>Evidence ZIP</a>
            <a className="btn" href={`/api/scans/${scan.id}/report.html`} target="_blank" rel="noreferrer">Open report</a>
          </div>)}
      </div>

      {running ? <Live scan={scan} /> : (
        <>
          <div className="kinds view">
            <button className={view === "summary" ? "on" : ""} onClick={() => setView("summary")}>Summary</button>
            <button className={view === "tech" ? "on" : ""} onClick={() => setView("tech")}>Technical details</button>
          </div>
          {view === "tech" ? <Technical scan={scan} reload={load} />
            : isEmail ? <EmailResult scan={scan} back={back} go={go} />
            : <DomainResult scan={scan} open={open} />}
        </>)}
    </div>
  );
}
