import { useState } from "react";

export const FEATURE_NAMES = {
  attack_surface: "Attack surface", email: "Email", vulns: "Vulnerabilities",
  documents: "Documents", darkweb: "Dark web", lab: "Active checks",
};

// Grade from the 0-100 risk score (same bands as the report).
export const grade = (s) => (s == null ? "–" : s < 10 ? "A" : s < 25 ? "B" : s < 50 ? "C" : s < 75 ? "D" : "F");
export const bandColor = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)" };
export const ago = (ts) => {
  if (!ts) return "";
  const d = (Date.now() - new Date(ts.replace(" ", "T") + (ts.endsWith("Z") ? "" : "Z"))) / 1000;
  if (isNaN(d)) return ts;
  if (d < 60) return "just now"; if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`; return `${Math.floor(d / 86400)} d ago`;
};

export function Pill({ band, children }) {
  return <span className={`pill ${band}`}>{children ?? band}</span>;
}

// One finding: click to open "Why this score" and "How to fix" (steps={false} hides the fix when the page already shows it).
export function Finding({ f, i = 0, steps = true }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="finding" style={{ animationDelay: `${Math.min(i, 12) * 40}ms` }}>
      <div className="frow" onClick={() => setOpen(!open)}>
        <span className={`sev ${f.score >= 1 ? f.band : "Info"}`} />
        <span className="ftitle">{f.title}</span>
        <span className="fsrc">{f.source}</span>
        <span className="fscore">{f.counts === false ? <small>no points</small> : <>{f.score}<small>/25</small></>}</span>
      </div>
      {open && (
        <div className="fbody">
          {f.detail && <pre>{f.detail}</pre>}
          <h5>Why this score</h5>
          <p>{f.rationale}</p>
          <p className="formula" style={{ marginTop: 6 }}>severity {f.severity} × impact {f.impact} × confidence {f.confidence} = {f.score}</p>
          {steps && <><h5>How to fix</h5>
            <ol>{f.playbook.steps.map((s, k) => <li key={k}>{s}</li>)}</ol></>}
          {f.playbook.ref && <p className="t3 small" style={{ marginTop: 6 }}>Reference: {f.playbook.ref}</p>}
          {(f.evidence_url || f.query_id) && (
            <p className="t3 small" style={{ marginTop: 10 }}>Evidence: {f.evidence_url && /^https:\/\//.test(f.evidence_url) ?
              <a href={f.evidence_url} target="_blank" rel="noreferrer noopener">{f.evidence_url}</a> : f.evidence_url}
              {f.query_id ? ` · query #${f.query_id}` : ""}</p>)}
        </div>
      )}
    </div>
  );
}

// How the score adds up: each kind of problem gives points once, by its worst case (risk.py).
export function Points({ scan }) {
  if (!scan.risk.graded) return null;
  const total = scan.points.reduce((n, p) => n + p.points, 0);
  return (
    <section className="block">
      <details className="points">
        <summary>How we got {scan.risk.score} of 100</summary>
        {scan.points.length === 0 ? <p>We found no confirmed problem, so there are no points.</p> : (
          <table><tbody>
            {scan.points.map((p) => <tr key={p.title}><td>{p.title}</td><td style={{ color: bandColor[p.band] }}>{p.band}</td><td>{p.points}</td></tr>)}
            <tr><th>Total points</th><th /><th>{total}</th></tr>
          </tbody></table>)}
        {total > 0 && <p>Score = 100 × {total} ÷ ({total} + 55) = {scan.risk.score}. The score can get close to 100 but one small problem can never push it there.</p>}
        <p>Each kind of problem counts once, by its worst case. Things we did not find, sources that did not answer, normal facts and unconfirmed leads give no points.</p>
      </details>
    </section>
  );
}
