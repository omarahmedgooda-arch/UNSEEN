import { useState } from "react";
import { api } from "../api.js";

export const SOURCES = {
  attack_surface: "crt.sh · DNS · RDAP/WHOIS · Shodan (InternetDB / API) · Censys · VirusTotal",
  email: "SPF/DMARC (DNS) · Hudson Rock · XposedOrNot",
  vulns: "Shodan · NVD (NIST) · CISA KEV · FIRST EPSS · Shodan CVEDB",
  documents: "Wayback CDX · theHarvester · Hunter.io · exiftool · Google dorks (manual)",
  darkweb: "ransomware.live · Ahmia (titles only, no onion visits, no downloads)",
  lab: "Nmap top-1000 + safe NSE · TLS/headers checks · Nuclei (non-destructive; lab, verified owner or approved engagement only)",
};

export function Upload({ id, reload }) {
  const [msg, setMsg] = useState("");
  async function send(e) {
    const file = e.target.files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    try {
      const r = await api(`/api/scans/${id}/metadata`, { method: "POST", body: fd });
      setMsg(`Metadata extracted. SHA-256 ${r.sha256}`);
      reload();
    } catch (err) { setMsg(err.message); }
  }
  return (
    <div className="panel">
      <h3>Document metadata <small>exiftool</small></h3> upload a document the organisation gave you (UNSEEN never downloads files from the target).{" "}
      <input type="file" accept=".pdf,.docx,.xlsx,.pptx,.doc,.xls,.ppt,.jpg,.jpeg,.png" onChange={send} />
      {msg && <div className="hash">{msg}</div>}
    </div>
  );
}

export function Coverage({ cov }) {
  if (!cov) return null;
  const tools = [["nmap", "Nmap (ports + versions + safe NSE)"], ["web", "TLS / headers / cookies"], ["protection", "WAF / protection check"], ["nuclei", "Nuclei templates"]];
  const ok = (v) => v && !/fail|not installed|no web|skipped/.test(v);
  return (
    <div className="panel">
      <h3>Active coverage <small>what really ran: gaps are shown, never hidden</small></h3>
      {cov.target && <p className="muted">Target <b>{cov.target}</b> · profile <b>{cov.profile}</b></p>}
      <div className="corrstats">
        {tools.map(([k, label]) => (
          <div key={k}><b className={ok(cov[k]) ? "green" : "red"}>{ok(cov[k]) ? "✓" : "✗"}</b><span>{label}<br />{cov[k]}</span></div>
        ))}
        <div><b>{cov.ports_scanned}</b><span>TCP ports scanned</span></div>
        <div><b>{cov.open_ports}</b><span>open ports</span></div>
        <div><b>{cov.nse_scripts}</b><span>NSE scripts with output</span></div>
        <div><b>{cov.web_urls}</b><span>web URLs checked</span></div>
      </div>
    </div>
  );
}

export function CveTable({ cves }) {
  if (!cves?.length) return null;
  return (
    <div className="panel">
      <h3>CVE intelligence</h3>
      <table>
        <thead><tr><th>CVE</th><th>NVD CVSS v3</th><th>FIRST EPSS</th><th>CISA KEV</th><th>Hosts</th></tr></thead>
        <tbody>{cves.map((c) => (
          <tr key={c.cve}>
            <td><a href={`https://nvd.nist.gov/vuln/detail/${c.cve}`} target="_blank" rel="noreferrer noopener">{c.cve}</a></td>
            <td>{c.cvss ?? "-"}</td><td>{c.epss ? Number(c.epss).toFixed(3) : "-"}</td>
            <td className={c.kev ? "red" : ""}>{c.kev ? `YES (due ${c.kev_due})` : "no"}</td><td>{c.hosts.join(", ")}</td>
          </tr>))}
        </tbody>
      </table>
    </div>
  );
}

export function Registration({ reg }) {
  if (!reg) return null;
  const days = reg.expires ? Math.round((new Date(reg.expires) - Date.now()) / 86400000) : null;
  const rows = [
    ["Registrar", reg.registrar],
    ["Registered", reg.created],
    ["Last changed", reg.updated],
    ["Expires", reg.expires && `${reg.expires}${days != null ? ` (${days} days)` : ""}`],
    ["Name servers", reg.nameservers?.length ? reg.nameservers.join(", ") : null],
    ["Status", reg.status?.length ? reg.status.join(", ") : null],
  ].filter(([, v]) => v);
  return (
    <div className="panel">
      <h3>Domain registration <small>WHOIS via RDAP · registry lookup (passive)</small></h3>
      <table>
        <tbody>{rows.map(([k, v]) => (
          <tr key={k}><th style={{ textAlign: "left", width: 150, color: "var(--t3)", fontWeight: 500 }}>{k}</th><td>{v}</td></tr>
        ))}</tbody>
      </table>
      <p className="t3 small" style={{ marginTop: 8 }}>Information only, not scored. Registrant name, email, phone and address are redacted before storage (TC-03).</p>
    </div>
  );
}

export function Dorks({ dorks }) {
  if (!dorks?.length) return null;
  return (
    <div className="panel">
      <h3>Manual Google dorks <small>opened by the analyst, not run by UNSEEN</small></h3>
      <div className="dorks">{dorks.map((d) => <a key={d.name} href={d.url} target="_blank" rel="noreferrer noopener" title={d.query}>{d.name}</a>)}</div>
    </div>
  );
}
