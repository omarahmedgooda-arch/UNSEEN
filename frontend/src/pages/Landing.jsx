import { useEffect, useRef, useState } from "react";

// Public landing page ("/"). Pure presentation: the demo panel below is an animation, not real data.
// Motion: elements with class "rv" fade/slide in when they scroll into view (IntersectionObserver).

function useReveal() {
  useEffect(() => {
    const io = new IntersectionObserver((entries) => entries.forEach((e) => {
      if (e.isIntersecting) { e.target.classList.add("on"); io.unobserve(e.target); }
    }), { threshold: 0.15 });
    document.querySelectorAll(".rv").forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);
}

// Placeholder text that types example domains.
function useTyping(words) {
  const [text, setText] = useState("");
  useEffect(() => {
    let w = 0, c = 0, del = false, t;
    const tick = () => {
      const word = words[w];
      setText(word.slice(0, c));
      if (!del && c < word.length) c++;
      else if (!del) { del = true; t = setTimeout(tick, 1600); return; }
      else if (c > 0) c--;
      else { del = false; w = (w + 1) % words.length; }
      t = setTimeout(tick, del ? 40 : 90);
    };
    tick();
    return () => clearTimeout(t);
  }, []);
  return text;
}

function Counter({ to }) {
  const ref = useRef(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    const io = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return;
      io.disconnect();
      const t0 = performance.now();
      const f = (t) => { const p = Math.min((t - t0) / 1400, 1); setN(Math.round(to * (1 - (1 - p) ** 3))); if (p < 1) requestAnimationFrame(f); };
      requestAnimationFrame(f);
    });
    io.observe(ref.current);
    return () => io.disconnect();
  }, [to]);
  return <b ref={ref}>{n}</b>;
}

const LINES = [["✓", "low", "crt.sh", "18 subdomains"], ["✓", "low", "shodan", "11 open services"], ["✓", "low", "nvd/kev", "9 CVEs · 1 exploited"],
  ["!", "high", "dmarc", "policy missing"], ["✓", "low", "nmap", "4 open ports"], ["✗", "crit", "waf", "0/5 attacks blocked"], ["✓", "low", "report", "sha256 3f9a…c21e"]];
const FEATURES = [
  ["◎", "Attack surface", "Subdomains, IPs and exposed services.", "crt.sh · DNS · Shodan · Censys"],
  ["@", "Email exposure", "Spoofing protection and breached addresses.", "SPF · DMARC · XposedOrNot"],
  ["!", "Vulnerabilities", "Known CVEs, ranked by real-world exploitation.", "NVD · CISA KEV · EPSS"],
  ["▤", "Documents & dorks", "Public files and the metadata inside them.", "Wayback · exiftool"],
  ["◐", "Dark web", "Ransomware claims and onion mentions. No downloads.", "ransomware.live · Ahmia"],
  ["≡", "Evidence report", "Risk score, scan-to-scan diff and a hashed ZIP.", "Report · SHA-256 · diff"],
];

export default function Landing() {
  useReveal();
  const typed = useTyping(["team-unseen.com", "scanme.nmap.org", "yourcompany.com"]);
  const [domain, setDomain] = useState("");
  const [kind, setKind] = useState("domain");   // Domain or Email: each accepts only its own input
  const [bad, setBad] = useState("");
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 10);
    window.addEventListener("scroll", on);
    return () => window.removeEventListener("scroll", on);
  }, []);
  // No login wall: the visitor types a domain first. We remember it, and the app asks them to
  // sign in / sign up with Google only when the scan is about to start (then it starts by itself).
  const go = (e) => {
    e.preventDefault();
    const d = domain.trim();
    if (d && kind === "domain" && d.includes("@")) return setBad("This looks like an email. Choose Email.");
    if (d && kind === "email" && !d.includes("@")) return setBad("This looks like a domain. Choose Domain.");
    if (d) sessionStorage.setItem("unseen_pending_scan", d);
    window.location.href = "/app" + (d ? `?domain=${encodeURIComponent(d)}` : "");
  };

  return (
    <div className="land">
      <nav className={scrolled ? "scrolled" : ""}>
        <span className="wm">UNSEEN</span>
        <a href="#how">How it works</a><a href="#checks">What we check</a><a href="#modes">Passive &amp; Active</a>
        <a className="btn" href="/app">Sign in</a>
      </nav>

      <section className="hero">
        <div className="gridbg" /><div className="glow" />
        <span className="eyebrow">External attack surface &amp; OSINT exposure</span>
        <h1>See what attackers see <span>before they do.</span></h1>
        <p className="lead">UNSEEN maps your domain's public footprint, from subdomains and open services to leaked mentions, and tells you what to fix first.</p>
        <div className="seg kind">
          <button type="button" className={kind === "domain" ? "on" : ""} onClick={() => { setKind("domain"); setBad(""); }}>Domain</button>
          <button type="button" className={kind === "email" ? "on" : ""} onClick={() => { setKind("email"); setBad(""); }}>Email</button>
        </div>
        <form className="try" onSubmit={go}>
          <input value={domain} onChange={(e) => { setDomain(e.target.value); setBad(""); }} placeholder={kind === "email" ? "you@yourdomain.com" : (typed || " ")} aria-label={kind === "email" ? "Email" : "Domain"} />
          <button>Scan</button>
        </form>
        <p className="hint">{bad ? <span style={{ color: "#f08a8a" }}>{bad}</span> : kind === "email"
          ? "See how many known breaches an email is in. Details only for its owner."
          : "Passive by default. Active checks only after you prove you own the domain."}</p>

        <div className="preview rv">
          <div className="scanline" />
          <div className="pv-top"><i /><i /><i /><span className="mono t3 small" style={{ marginLeft: 10 }}>scan · team-unseen.com</span></div>
          <div className="pv">
            <div>{LINES.map(([s, c, name, txt], i) => (
              <div key={name} className="ln" style={{ animationDelay: `${0.4 + i * 0.5}s` }}>
                <span style={{ color: `var(--${c})` }}>{s}</span> <b>{name.padEnd(8, "\u00a0")}</b>{txt}
              </div>))}
            </div>
            <div>
              <div className="row">
                <Ring score={68} color="var(--high)" />
                <div><div style={{ fontWeight: 600, color: "var(--high)" }}>High risk · Grade D</div><div className="t3 small">22 findings · 2 critical</div></div>
              </div>
              <div style={{ marginTop: 18 }}>
                {[["crit", <><span className="mono small">CVE-2023-44487</span> on nginx</>], ["crit", "Ransomware leak mention"], ["high", "No DMARC: email spoofing"], ["high", "No WAF protection"]].map(([c, t], i) => (
                  <div key={i} className="pvf" style={{ animationDelay: `${2 + i * 0.3}s` }}><span className="sev" style={{ background: `var(--${c})` }} />{t}</div>))}
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="how">
        <div className="kicker rv">How it works</div>
        <h2 className="rv d1">Three steps from a domain name to a fix list.</h2>
        <div className="cards3">
          {[["01", "Enter a domain", "Every request passes a scope gate first. Unapproved targets are blocked and logged."],
            ["02", "We collect the evidence", "Public sources are queried and every response is saved with its date, URL and SHA-256."],
            ["03", "You get a ranked fix list", "Each finding says why it scored that way and exactly how to close it."]].map(([n, h, p], i) => (
            <div key={n} className={`card3 rv d${i + 1}`}><div className="n">{n}</div><h3>{h}</h3><p>{p}</p></div>))}
        </div>
      </section>

      <section id="checks">
        <div className="kicker rv">What we check</div>
        <h2 className="rv d1">Six views of your exposure, one score.</h2>
        <div className="feat">
          {FEATURES.map(([ic, h, p, src], i) => (
            <div key={h} className={`rv d${i % 3}`}><div className="ic">{ic}</div><h3>{h}</h3><p>{p}</p><div className="src">{src}</div></div>))}
        </div>
      </section>

      <section id="modes">
        <div className="kicker rv">Passive &amp; Active</div>
        <h2 className="rv d1">Look from outside. Test from inside, only when it's yours.</h2>
        <div className="split">
          <div className="mode rv"><span className="tag">Always available</span><h3>Passive</h3><p className="t3">No traffic is sent to the target.</p>
            <ul><li>Public records and search engines</li><li>Certificate and DNS history</li><li>Breach and leak indexes</li></ul></div>
          <div className="mode a rv d1"><span className="tag">Owner verified</span><h3>Active</h3><p className="t3">Unlocked by a DNS record or a file you place.</p>
            <ul><li>Port and service scan</li><li>TLS and security headers</li><li>Protection check: what your WAF blocks</li></ul></div>
        </div>
        <div className="nums">
          <div className="rv"><Counter to={12} /><span>intelligence sources</span></div>
          <div className="rv d1"><Counter to={1000} /><span>ports checked per host</span></div>
          <div className="rv d2"><Counter to={100} /><span>% of evidence hashed</span></div>
          <div className="rv d3"><b>0</b><span>leaked files downloaded</span></div>
        </div>
      </section>

      <section className="final">
        <div className="kicker rv">See the unseen</div>
        <h2 className="rv d1">Know your exposure in minutes.</h2>
        <div className="seg kind rv d1" style={{ margin: "30px auto 0" }}>
          <button type="button" className={kind === "domain" ? "on" : ""} onClick={() => { setKind("domain"); setBad(""); }}>Domain</button>
          <button type="button" className={kind === "email" ? "on" : ""} onClick={() => { setKind("email"); setBad(""); }}>Email</button>
        </div>
        <form className="try rv d2" onSubmit={go}>
          <input value={domain} onChange={(e) => { setDomain(e.target.value); setBad(""); }} placeholder={kind === "email" ? "you@yourdomain.com" : "yourdomain.com"} aria-label={kind === "email" ? "Email" : "Domain"} />
          <button>Start a scan</button>
        </form>
        {bad && <p className="hint rv d2" style={{ color: "#f08a8a" }}>{bad}</p>}
      </section>
      <footer><span className="wm" style={{ fontSize: 12 }}>UNSEEN</span><span className="ml">See the unseen.</span></footer>
    </div>
  );
}

// Animated score ring (also used in the app).
export function Ring({ score, color, size = 96 }) {
  const [p, setP] = useState(0);
  useEffect(() => { const t = setTimeout(() => setP(Number(score) || 0), 150); return () => clearTimeout(t); }, [score]);
  const c = 2 * Math.PI * 42;
  return (
    <svg className="ring" width={size} height={size} viewBox="0 0 100 100">
      <circle cx="50" cy="50" r="42" stroke="var(--line)" strokeWidth="8" fill="none" />
      <circle className="p" cx="50" cy="50" r="42" stroke={color} strokeWidth="8" fill="none" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={c * (1 - p / 100)} transform="rotate(-90 50 50)" />
      <text x="50" y="59" textAnchor="middle" fill="var(--t1)" fontSize="26" fontWeight="600" fontFamily="Inter">{score}</text>
    </svg>
  );
}
