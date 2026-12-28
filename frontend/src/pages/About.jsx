import { useEffect, useRef, useState } from "react";
import Eye, { LabelledEye } from "../components/Eye.jsx";
import { AREAS, STATE_COLOR } from "../components/areas.js";

// The part of the home page that explains UNSEEN to a new visitor.
// A real scan of our own practice domain, unseen.test (80 of 100, grade F).
const EXAMPLE = [["attack_surface", "High", 1], ["email", "Critical", 1], ["vulns", "High", 2], ["documents", "High", 1], ["darkweb", "Critical", 1]];

export default function About({ onStart }) {
  const [now, setNow] = useState(0);                 // the area in the middle of the screen lights its slice of the eye
  const list = useRef(null);
  useEffect(() => {
    const io = new IntersectionObserver((seen) => seen.forEach((e) => e.isIntersecting && setNow(Number(e.target.dataset.i))), { rootMargin: "-45% 0px -45% 0px" });
    [...list.current.children].forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);

  return (
    <div className="about">
      <section id="checks" className="tour">
        <h2>Six questions a stranger can already answer about you.</h2>
        <div className="tourbody">
          <div className="stick">
            <Eye slices={AREAS.map((_, i) => (i === now ? "#b9a3e8" : "#2c2547"))} label={`${AREAS[now].name} is lit`}><b>{AREAS[now].name}</b></Eye>
          </div>
          <ol ref={list}>
            {AREAS.map((a, i) => (
              <li key={a.id} data-i={i} className={i === now ? "on" : ""}>
                <h3>{a.ask}</h3><p>{a.about}</p><small>{a.from}</small>
              </li>))}
          </ol>
        </div>
      </section>

      <section id="how" className="how2">
        <div>
          <h2>You type a name. The eye answers.</h2>
          <ol>
            <li><b>Type a domain or an email.</b> Sign in with Google and the check starts.</li>
            <li><b>We read public sources.</b> Every answer is saved with its time and a fingerprint, so you can prove it later.</li>
            <li><b>Each slice gets a colour.</b> Red means fix it now, green means fine. You get a grade from A to F and the first things to fix.</li>
          </ol>
        </div>
        <figure>
          <LabelledEye label="Example result: grade F, 80 of 100" slices={EXAMPLE.map(([id, s, n]) => ({ id, name: AREAS.find((a) => a.id === id).name, text: `${n} to fix`, color: STATE_COLOR[s] }))}>
            <strong className="gradebig" style={{ color: STATE_COLOR.Critical }}>F</strong><span>80 of 100</span>
          </LabelledEye>
          <figcaption>A real result: unseen.test, the practice domain we built with holes on purpose.</figcaption>
        </figure>
      </section>

      <section id="modes" className="modes">
        <h2>We look. We knock only if the house is yours.</h2>
        <div>
          <div><h3>Passive</h3><p>We ask public sources what they already know. No traffic is sent to the target, so nothing changes for the site.</p></div>
          <div><h3>Active</h3><p>We test the site itself: open ports, headers and firewall. It unlocks after you add a DNS record or a file that proves the domain is yours.</p></div>
        </div>
      </section>

      <section className="last">
        <h2>What can they see about you?</h2>
        <button onClick={onStart}>Scan a domain or an email</button>
      </section>
      <footer><span className="wm">UNSEEN</span><span>Copyright (c) 2026 UNSEEN</span></footer>
    </div>
  );
}
