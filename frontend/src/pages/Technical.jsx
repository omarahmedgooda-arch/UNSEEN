import { useState } from "react";
import { FEATURE_NAMES, Finding } from "../components/ui.jsx";
import Correlation from "../components/Correlation.jsx";
import Evidence from "./Evidence.jsx";
import { Coverage, CveTable, Dorks, Registration, SOURCES, Upload } from "./Extras.jsx";

// Technical details: every single finding with its score, sources, extra tables and the evidence log.
export default function Technical({ scan, reload }) {
  const [tab, setTab] = useState("all");
  const areas = Object.keys(FEATURE_NAMES).filter((k) => scan.findings.some((f) => f.feature === k));
  const shown = tab === "all" ? scan.findings : scan.findings.filter((f) => f.feature === tab);
  return (
    <>
      <div className="tabs">
        <button className={tab === "all" ? "on" : ""} onClick={() => setTab("all")}>All<em>{scan.findings.length}</em></button>
        {areas.map((k) => (
          <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {FEATURE_NAMES[k]}<em>{scan.findings.filter((f) => f.feature === k).length}</em></button>))}
        <button className={tab === "evidence" ? "on" : ""} onClick={() => setTab("evidence")}>Evidence</button>
      </div>

      {tab === "all" && <p className="hint">Each finding scores severity × impact × confidence, up to 25. Open one to see why. “No points” means it is information, not a problem.</p>}
      {tab !== "all" && tab !== "evidence" && <p className="hint">Sources: {SOURCES[tab]}</p>}
      {tab === "attack_surface" && <Registration reg={scan.summary?.attack_surface?.registration} />}
      {tab === "lab" && <><Coverage cov={scan.summary?.lab?.coverage} /><Correlation scan={scan} /></>}
      {tab === "vulns" && <CveTable cves={scan.summary?.vulns?.cves} />}
      {tab === "documents" && <><Upload id={scan.id} reload={reload} /><Dorks dorks={scan.summary?.documents?.dorks} /></>}
      {tab === "evidence" ? <Evidence scan={scan} /> : (
        <div style={{ marginTop: 10 }}>
          {shown.length ? shown.map((f, i) => <Finding key={f.id} f={f} i={i} />) : <div className="empty">No findings in this area.</div>}
        </div>)}
    </>
  );
}
