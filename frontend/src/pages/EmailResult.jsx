import { STATE_COLOR } from "../components/areas.js";
import { LabelledEye } from "../components/Eye.jsx";
import { grade, Points } from "../components/ui.jsx";

// Result of an email check: the eye with two slices (two questions), then what to do.
// Privacy (TC-03): for an address that is not proven to be the user's, the backend sends only the number of breaches.
const STEPS = {
  malware: [
    ["Clean the infected computer first", "Scan it with an antivirus, or reinstall it. Until then, a new password typed on it can be stolen too."],
    ["Change your passwords from another device", "Start with this email account, then your bank, then everything saved in the browser."],
    ["Sign out everywhere", "Most accounts have “Sign out of all devices”. It cuts off anyone who is already inside."],
    ["Turn on two-step login", "A stolen password is then not enough to get in."]],
  breach: [
    ["Change the password on the breached sites", "If you used the same password anywhere else, change it there too."],
    ["Turn on two-step login", "Start with this email account, because it can reset all the others."],
    ["Be careful with unexpected messages", "Scammers use breach lists. Do not open links that ask you to log in or pay."]],
  clean: [
    ["Use a different password for every site", "A password manager remembers them for you."],
    ["Turn on two-step login", "Start with your email and your bank."],
    ["Check again from time to time", "New breaches are published every month."]],
};

export default function EmailResult({ scan, back, go }) {
  const r = scan.risk, email = scan.summary?.email ?? {};
  const hidden = r.count_only;                                 // not proven to be the user's address
  const down = (source) => r.missing.includes(source) || r.missing.includes("email step");
  const names = email.emails?.[0]?.breaches ?? [];             // empty for a hidden address
  const breaches = down("XposedOrNot") ? null : hidden ? email.breaches : names.length;
  const infected = hidden || down("Hudson Rock") ? null : email.hudson_rock_email?.infections ?? 0;
  const lastSeen = email.hudson_rock_email?.dates?.at(-1);
  const partial = breaches === 0 && infected === null && !hidden;   // no breach, but the malware check is missing
  const steps = infected ? "malware" : breaches ? "breach" : "clean";

  const headline = infected ? "Malware took passwords from a computer using this email"
    : breaches ? `Found in ${breaches} known data breach${breaches === 1 ? "" : "es"}`
    : breaches === null ? "We could not check this email"
    : partial ? "No known breach, but one check is missing"
    : "Not found in any known data breach";
  const text = infected ? "Treat every password saved on that computer as known to someone else."
    : breaches ? "A site this email signed up to was hacked, and its user list got out. The password used there may be out too."
    : breaches === null ? "The breach database did not answer. This is not a clean result. Try again in a few minutes."
    : partial ? "The malware check did not answer, so this is not a clean result yet. Try again in a few minutes."
    : "That is good news. It covers known, published breaches only, so it is not a guarantee.";
  const color = infected ? STATE_COLOR.Critical : breaches ? STATE_COLOR.High : breaches === null || partial ? "var(--acc2)" : STATE_COLOR.ok;
  const slices = [
    { id: "breach", name: "Data breaches", color: STATE_COLOR[breaches === null ? "gap" : breaches ? "High" : "ok"], dim: breaches === null, text: breaches === null ? "No answer yet" : breaches ? `Found in ${breaches}` : "Not found" },
    { id: "malware", name: "Stolen by malware", color: STATE_COLOR[infected === null ? "gap" : infected ? "Critical" : "ok"], dim: infected === null,
      text: hidden ? "Only for the owner" : infected === null ? "No answer yet" : infected ? `On ${infected} computer${infected === 1 ? "" : "s"}` : "Not seen" }];

  return (
    <>
      <section className="answer email">
        <LabelledEye slices={slices} label={headline}>
          <strong className="gradebig" style={{ color }}>{infected ? "!" : partial ? "?" : breaches ?? "?"}</strong>
          {!infected && !partial && breaches !== null && <span>known breach{breaches === 1 ? "" : "es"}</span>}
        </LabelledEye>
        <div className="says">
          <h2>{headline}</h2>
          <p>{text}</p>
          {names.length > 0 && <p>{infected ? "It is also in these breaches: " : "Where: "}<b>{names.join(", ")}</b></p>}
          {infected > 0 && lastSeen && <p>Last seen <b>{new Date(lastSeen).toLocaleDateString("en-GB", { dateStyle: "long", timeZone: "UTC" })}</b></p>}
          {r.graded && <p className="fine">Score {r.score} of 100, {r.missing.length ? "at least " : ""}grade {grade(r.score)}. A is best, F is worst.</p>}
          {(breaches === null || partial) && !infected && <button onClick={back}>Check again</button>}
        </div>
      </section>

      {hidden && (
        <div className="gapbox">
          <p><b>Is this your email?</b> Sign in with Google using this address to see the breach names and the malware check.
            If you own {scan.domain}, prove it on the Scope page.</p>
          <button className="ghost" onClick={() => go("/app/scope")}>Prove a domain</button>
        </div>)}

      {(breaches !== null || infected > 0) && (
        <section className="block">
          <h2>{steps === "clean" ? "Keep it safe" : hidden ? "What the owner should do" : "What to do, in this order"}</h2>
          <ol className={steps === "clean" ? "plan tips" : "plan"}>{STEPS[steps].map(([t, d]) => <li key={t}><div><b>{t}</b><p>{d}</p></div></li>)}</ol>
        </section>)}
      <section className="block words">
        <h2>What these words mean</h2>
        <p><b>Data breach.</b> A website is hacked and its user list leaks.</p>
        <p><b>Password-stealing malware.</b> A program that copies every password saved in a browser and sends it to criminals.{hidden && " We did not look this up, because this address is not proven to be yours."}</p>
      </section>
      <Points scan={scan} />
      <p className="hint">Personal addresses are never stored in full, so this one is hidden here too.</p>
    </>
  );
}
