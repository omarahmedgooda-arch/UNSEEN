import { useEffect, useState } from "react";
import { api } from "../api.js";

const CLS = { CONFIRMED: "Low", "NEW (active only)": "Critical", "NOT CONFIRMED": "Medium", "NOT TESTED": "Medium", SKIPPED: "Medium" };

// Passive (what third parties say) vs Active (what our own checks saw).
export default function Correlation({ scan }) {
  const [rows, setRows] = useState([]);
  useEffect(() => { api(`/api/scans/${scan.id}/correlation`).then(setRows).catch(() => {}); }, [scan.id, scan.status]);
  if (scan.mode !== "active") return null;
  const n = (r) => rows.filter((x) => x.result === r).length;
  return (
    <div className="panel">
      <h3>Passive vs Active correlation <small>third-party data checked against our own non-destructive scan</small></h3>
      {!rows.length && <p className="dim">Runs after the active checks finish.</p>}
      {rows.length > 0 && (
        <>
          <div className="corrstats">
            <div><b className="green">{n("CONFIRMED")}</b><span>Confirmed</span></div>
            <div><b className="red">{n("NEW (active only)")}</b><span>New (active only)</span></div>
            <div><b>{n("NOT CONFIRMED")}</b><span>Not confirmed</span></div>
          </div>
          <table><thead><tr><th>Type</th><th>Item</th><th>Result</th><th>Explanation</th></tr></thead>
            <tbody>{rows.map((c) => (
              <tr key={c.id}><td>{c.kind}</td><td>{c.subject}</td><td><span className={`pill ${CLS[c.result]}`}>{c.result}</span></td><td>{c.note}</td></tr>
            ))}</tbody></table>
        </>
      )}
    </div>
  );
}
