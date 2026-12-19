import { useEffect, useState } from "react";
import { api } from "../api.js";

export default function Evidence({ scan }) {
  const [qs, setQs] = useState([]);
  const [diff, setDiff] = useState(null);
  useEffect(() => {
    api(`/api/scans/${scan.id}/queries`).then(setQs);
    if (scan.previous_scan) api(`/api/scans/${scan.id}/diff`).then(setDiff);
  }, [scan.id, scan.status]);

  return (
    <>
      <p className="t3 small" style={{ marginTop: 18 }}>Personal data redacted before storage: {scan.summary?.redactions ?? 0} items.</p>
      <div className="panel">
        <h3>Compared with the previous scan <small>repeatability · TC-05</small></h3>
        {!scan.previous_scan && <p className="dim">No earlier scan of this domain. Run it again to compare.</p>}
        {diff && (
          <>
            <p><b>vs scan #{diff.old_scan}:</b> {diff.verdict}</p>
            <p className="dim">New {diff.added.length} · Resolved {diff.removed.length} · Score changed {diff.changed.length} · Unchanged {diff.unchanged}</p>
            {diff.added.map((f) => <div key={f.key} className="green">+ {f.title}</div>)}
            {diff.removed.map((f) => <div key={f.key} className="red">− {f.title}</div>)}
          </>
        )}
      </div>
      <div className="panel">
        <h3>Query log <small>{qs.length} queries · every call is dated, sourced and hashed</small></h3>
        <div style={{ overflowX: "auto" }}>
        <table>
          <thead><tr><th>#</th><th>Date (UTC)</th><th>Source</th><th>URL / command</th><th>Status</th><th>SHA-256 (stored)</th><th>Redact.</th></tr></thead>
          <tbody>{qs.map((q) => (
            <tr key={q.id}><td>{q.id}</td><td>{q.ts}</td><td>{q.source}</td><td className="url">{q.url}</td>
              <td>{q.status}</td><td className="hash">{q.sha256_stored}</td><td>{q.redactions}</td></tr>))}
          </tbody>
        </table></div>
      </div>
    </>
  );
}
