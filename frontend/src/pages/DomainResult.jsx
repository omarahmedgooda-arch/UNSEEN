import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { AREAS, STATE_COLOR } from "../components/areas.js";
import { LabelledEye } from "../components/Eye.jsx";
import { Finding, grade, Points } from "../components/ui.jsx";

// Summary of a domain scan: the eye with the grade, what to fix first, then one question and its answer per area.
// The words come from the backend (plain.py), the order from the score.
const VERDICT = { A: "Looks good", B: "Mostly fine", C: "Some things need fixing", D: "Needs attention", F: "Needs urgent attention" };
const GRADE_COLOR = { A: "var(--low)", B: "var(--low)", C: "var(--med)", D: "var(--high)", F: "var(--crit)" };
const URGENCY = { Critical: "Fix now", High: "Fix soon", Medium: "Improve", Low: "Good to know" };
const NAMES = Object.fromEntries(AREAS.map((a) => [a.id, a.name]));

// The numbers that answer each question: [number, label, is it bad news?]. count() reads the number in titles like "Onion search mentions: 2".
const count = (f) => Number(f.title.match(/: (\d+)/)?.[1] ?? 1);
const sum = (list) => list.reduce((n, f) => n + count(f), 0);
// A number is null when we could not look: no DNS answer means we know nothing about open services or fake emails.
const FIGURES = {
  attack_surface: (is, key, no) => [[no("DNS records") ? null : is("exposed_risky_port").length, "sensitive service(s) open", true], [key("attack_surface:sub:").length, "sub-site(s) found"], [no("DNS records") ? null : key("attack_surface:port:").length, "service(s) online"]],
  email: (is, key, no) => [[sum(key("email:hr:employees")), "infected staff computer(s)", true], [sum(key("email:hr:users")), "stolen customer login(s)", true], [no("SPF/DMARC not assessed") || no("Source unavailable: DNS") ? null : [...is("spf"), ...is("dmarc")].length, "gap(s) that let others fake your email", true]],
  vulns: (is) => [[is("cve_kev").length, "already used by hackers", true], [is("cve_kev").length + is("cve").length, "known weak spot(s)", true]],
  documents: (is) => [[sum(is("archived_sensitive_file")), "private file(s) in public", true], [sum(is("archived_docs")), "old document(s)"], [is("doc_metadata").length, "with hidden details"]],
  darkweb: (is) => [[is("ransomware_claim").filter((f) => !f.title.startsWith("Possible")).length, "ransomware claim(s)", true], [sum(is("onion_mention")), "mention(s)"]],
  lab: (is, key) => [[key("lab:").filter((f) => f.plain.kind === "problem" && f.band !== "Low").length, "problem(s) our tests saw", true], [key("lab:nmap:").filter((f) => f.plain.kind === "problem").length, "new open port(s)"]],
};

// 3 open ports are one problem in 3 places: findings with the same plain title become one group.
function groupProblems(findings) {
  const groups = {};
  for (const f of findings) {                                  // findings arrive sorted by score, worst first
    if (f.plain.kind !== "problem") continue;
    const g = (groups[f.plain.title] ??= { ...f.plain, band: f.band, feature: f.feature, steps: f.playbook.steps, items: [] });
    g.items.push(f);
  }
  return Object.values(groups);
}

function Problem({ g }) {
  const [all, setAll] = useState(false);
  const items = all ? g.items : g.items.slice(0, 8);
  return (
    <article className="prob">
      <h3><span className={`tagpill ${g.band}`}>{URGENCY[g.band]}</span>{g.title}</h3>
      <p>{g.what}</p>
      <p className="do"><b>What to do:</b> {g.todo}</p>
      <details className="more">
        <summary>{g.items.length > 1 ? `Show the ${g.items.length} places and the steps` : "Show exactly what we found and the steps"}</summary>
        <ol>{g.steps.map((s) => <li key={s}>{s}</li>)}</ol>
        {items.map((f) => <Finding key={f.id} f={f} steps={false} />)}
        {g.items.length > items.length && <button className="ghost small" onClick={() => setAll(true)}>Show all {g.items.length}</button>}
      </details>
    </article>
  );
}

// The window with the explanation. <dialog> gives Escape to close and keyboard focus for free.
function Sheet({ title, problems, good, unchecked, close }) {
  const ref = useRef(null);
  useEffect(() => { ref.current.showModal(); }, []);
  return (
    <dialog className="sheet" ref={ref} onClose={close} onClick={(e) => e.target === ref.current && ref.current.close()}>
      <div className="inner">
        <header><h2>{title}</h2><button className="ghost small" onClick={() => ref.current.close()}>Close</button></header>
        {problems.map((g) => <Problem key={g.title} g={g} />)}
        {good.length > 0 && <><h4>Checked, no problem found</h4><ul className="checks ok">{good.map((t) => <li key={t}>{t}</li>)}</ul></>}
        {unchecked.length > 0 && <><h4>Not checked</h4><ul className="checks">{unchecked.map((t) => <li key={t}>{t}</li>)}</ul></>}
      </div>
    </dialog>
  );
}

export default function DomainResult({ scan, open }) {
  const [sheet, setSheet] = useState(null);                    // which explanation window is open
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const r = scan.risk, g = grade(r.score);
  const problems = groupProblems(scan.findings);
  const incomplete = r.missing.length > 0;

  // Everything one area needs: its problems, good news, gaps, colour and numbers.
  const areas = AREAS.filter((a) => a.id !== "lab" || scan.mode === "active").map(({ id, name, ask }) => {
    const mine = scan.findings.filter((f) => f.feature === id), kind = (k) => mine.filter((f) => f.plain.kind === k).map((f) => f.plain.title);
    const found = problems.filter((p) => p.feature === id);
    const lost = scan.missing.filter((m) => m.area === id);
    const unchecked = [...new Set([...lost.map((m) => `${m.what[0].toUpperCase()}${m.what.slice(1)}: ${m.source} did not answer`), ...kind("not_checked")])];
    const good = [...new Set([...kind("good"), ...kind("not_found")])];
    const gap = lost.length > 0 || (!good.length && unchecked.length > 0);      // nothing to say yet: grey, never green
    const urgent = found.filter((p) => ["Critical", "High"].includes(p.band)).length;
    return {
      id, name, ask, problems: found, good, unchecked, gap,
      state: found.length ? found[0].band : gap ? "gap" : "ok",
      text: urgent ? `${urgent} to fix` : found.length ? (found[0].band === "Medium" ? "Can improve" : "Fine") : lost.length ? "No answer" : gap ? "Not checked" : "Nothing risky",
      figures: FIGURES[id]((c) => mine.filter((f) => f.category === c), (start) => mine.filter((f) => f.key.startsWith(start)), (text) => mine.some((f) => f.category === "gap" && f.title.includes(text))),
    };
  });
  const order = ["Critical", "High", "Medium", "gap", "Low", "ok"];
  const answers = [...areas].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));      // worst area first
  const plan = problems.filter((p) => p.band !== "Low");
  const show = (id) => { const a = areas.find((x) => x.id === id); setSheet({ title: a.name, ...a }); };

  async function again() {
    setBusy(true); setError("");
    try { open((await api("/api/scans", { method: "POST", body: { domain: scan.domain, mode: scan.mode } })).id); }
    catch (e) { setError(e.message); setBusy(false); }
  }

  const urgent = plan.filter((p) => p.band !== "Medium").length;
  const text = !r.graded ? `Some answers are missing, so a grade would not be fair. This is not a clean result.${plan.length ? " What we did find is below." : ""}`
    : urgent ? `A stranger can see ${urgent} thing${urgent === 1 ? "" : "s"} that should be fixed. The most serious one: ${plan[0].title[0].toLowerCase()}${plan[0].title.slice(1)}.`
    : plan.length ? `Nothing is urgent. ${plan.length} thing${plan.length === 1 ? "" : "s"} can be better.`
    : "Public sources show no problem. That is a good sign, not a guarantee: private or very new problems do not show up here.";

  return (
    <>
      <section className="answer">
        <LabelledEye onPick={show} label={r.graded ? `Grade ${g}, ${r.score} of 100` : "Not graded"}
          slices={areas.map((a) => ({ id: a.id, name: a.name, text: a.text, color: STATE_COLOR[a.state], dim: a.state === "gap" }))}>
          <strong className="gradebig" style={{ color: r.graded ? GRADE_COLOR[g] : "var(--acc2)" }}>{r.graded ? g : "?"}</strong>
          {r.graded && <span>{r.score}{incomplete ? "+" : ""} of 100</span>}
        </LabelledEye>
        <div className="says">
          <h2>{!r.graded ? "We could not finish this check" : problems.length ? VERDICT[g] : "Nothing risky found"}</h2>
          <p>{text}</p>
          {r.graded && (
            <div className="scale">{["A", "B", "C", "D", "F"].map((l) => <i key={l} className={l === g ? `on g${l}` : ""}>{l}</i>)}
              <span>{incomplete ? `At least ${g}. ` : ""}A is best, F is worst</span></div>)}
          {incomplete && (
            <div className="gapbox">
              <p><b>{r.missing.length} source{r.missing.length === 1 ? "" : "s"} did not answer.</b> {r.graded ? "The real result can be worse, not better." : "This happens when a public service is busy."}</p>
              <button disabled={busy} onClick={again}>{busy ? <span className="spin" /> : "Scan again"}</button>
            </div>)}
          {error && <div className="alert">{error}</div>}
        </div>
      </section>

      {plan.length > 0 && (
        <section className="block">
          <h2>{urgent ? "Fix these first" : "What you can improve"}</h2>
          <ol className="plan">
            {plan.slice(0, 3).map((p) => (
              <li key={p.title}>
                <div><b>{p.title}</b><p>{p.todo}</p></div>
                <button className="ghost small" onClick={() => setSheet({ title: NAMES[p.feature], problems: [p], good: [], unchecked: [] })}>Explain</button>
              </li>))}
          </ol>
          {plan.length > 3 && <button className="link" onClick={() => setSheet({ title: "Everything to fix, worst first", problems: plan, good: [], unchecked: [] })}>See all {plan.length} things to fix</button>}
        </section>)}

      <section className="block">
        <h2>What a stranger can see</h2>
        {answers.map((a) => (
          <button key={a.id} className="qa" style={{ "--c": STATE_COLOR[a.state] }} onClick={() => show(a.id)}>
            <span className="q"><b>{a.ask}</b><span className={a.state === "gap" ? "gap" : ""}>{a.text}</span></span>
            <span className="figs">
              {a.figures.map(([n, label, bad]) => {
                const unknown = n === null || (n === 0 && a.gap);                              // 0 with a missing source is not a real 0
                return <span key={label} className={unknown ? "unknown" : bad && n ? "bad" : ""}><strong>{unknown ? "?" : n}</strong> {label.replace("(s)", n === 1 ? "" : "s")}</span>;
              })}
            </span>
            <span className="see">Explain</span>
          </button>))}
      </section>

      <Points scan={scan} />
      {sheet && <Sheet {...sheet} close={() => setSheet(null)} />}
    </>
  );
}
