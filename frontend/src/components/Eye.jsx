import { useEffect, useRef } from "react";

// The UNSEEN eye, used on every page: it asks (home), looks (while scanning) and answers (results).
// It is drawn on a canvas in three layers: 1) thin lines = the iris, 2) lines of text you only see where the light falls, 3) the pupil.
//   slices   one colour per area, for example ["#eb5757", "#4cb782"]. Without it the whole iris is violet.
//   big      the home page version: the iris is larger than the screen and the text sits in the pupil
//   covered  true = the pupil grows until it covers everything (used when we leave the page)
const VIOLET = ["#5b3fb0", "#8f74db", "#b9a3e8", "#6d53c4", "#e4d9ff"];
const HIDDEN = ["dev.example.com", "port 3389 open", "backup_2024.sql", "v=spf1 +all", "old-admin.example.com", "staff-handbook.docx", "ssh 22/tcp open",
  "vpn.example.com 200 OK", "author: j.d.", "_dmarc not found", "certificate expired", "index of /files", "test-server.example.com", "last seen 2019", "login page found", "mentioned x2"];
const TURN = Math.PI * 2;

// Draw the iris once on its own canvas. kind "lines" = coloured fibres, "text" = the hidden words.
function paint(kind, radius, pupil, slices) {
  const c = document.createElement("canvas");
  c.width = c.height = Math.ceil(radius * 2);
  const g = c.getContext("2d");
  g.translate(radius, radius);
  if (!slices) g.globalCompositeOperation = "lighter";            // crossing lines get brighter, like light (not for result colours: they must stay exact)
  const ring = pupil + (radius - pupil) * 0.3;                    // the inner ring every real iris has
  const count = kind === "text" ? Math.round(radius / 5) : Math.round((slices ? 1100 : 500) + radius * 2);
  for (let i = 0; i < count; i++) {
    const turn = (i + Math.random() * 0.6) / count;               // 0..1 around the eye, 0 = top
    const angle = turn * TURN - TURN / 4;
    if (kind === "text") {
      g.save(); g.rotate(angle);
      g.font = `${Math.max(10, radius / 58)}px "JetBrains Mono", monospace`;
      g.fillStyle = "#e4d9ff";
      let x = pupil * (1.08 + Math.random() * 0.25);
      while (x < radius) { const word = HIDDEN[Math.floor(Math.random() * HIDDEN.length)]; g.fillText(word, x, 0); x += g.measureText(word).width + radius / 30; }
      g.restore(); continue;
    }
    let color = VIOLET[Math.floor(Math.random() * VIOLET.length)];
    if (slices) {
      const at = turn * slices.length + 0.5, edge = Math.abs((at % 1) - 0.5);      // the first slice is centred at the top
      if (slices.length > 1 && edge > 0.475) continue;                             // a small gap between two slices
      color = slices[Math.floor(at) % slices.length];
    }
    const inner = Math.random() < 0.45;
    const from = inner ? pupil * 0.9 : ring * (0.85 + Math.random() * 0.25);
    const to = inner ? ring * (0.95 + Math.random() * 0.35) : radius * (0.72 + Math.random() * 0.28);
    const bend = (Math.random() - 0.5) * 0.09;
    g.strokeStyle = color;
    g.globalAlpha = (slices ? 0.22 : 0.1) + Math.random() ** 2 * 0.65;
    g.lineWidth = Math.max(slices ? 1.1 : 0.7, (radius / 420) * (0.5 + Math.random() * 1.5));
    g.beginPath();
    g.moveTo(Math.cos(angle) * from, Math.sin(angle) * from);
    g.quadraticCurveTo(Math.cos(angle + bend) * (from + to) / 2, Math.sin(angle + bend) * (from + to) / 2, Math.cos(angle) * to, Math.sin(angle) * to);
    g.stroke();
  }
  // Fade the outer edge into the dark.
  g.globalAlpha = 1; g.globalCompositeOperation = "destination-in";
  const fade = g.createRadialGradient(0, 0, pupil, 0, 0, radius);
  fade.addColorStop(0, "#000"); fade.addColorStop(0.72, "#000"); fade.addColorStop(1, "transparent");
  g.fillStyle = fade; g.fillRect(-radius, -radius, radius * 2, radius * 2);
  return c;
}

export default function Eye({ slices, big = false, covered = false, className = "", label, children }) {
  const box = useRef(null), canvas = useRef(null), live = useRef({});
  live.current.covered = covered;
  const look = slices ? slices.join() : "";

  useEffect(() => {
    const el = box.current, view = canvas.current, g = view.getContext("2d");
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const light = document.createElement("canvas"), lg = light.getContext("2d");
    let w, h, radius, pupil, lines, text, raf = 0, seen = true, mouse = null;
    let open = live.current.open ?? 2.4;                          // pupil size now: it starts wide, then closes to 1
    let lamp = null;

    function resize() {
      const dpr = Math.min(devicePixelRatio || 1, 1.5);
      const nw = Math.round(el.clientWidth * dpr), nh = Math.round(el.clientHeight * dpr);
      if (!nw || !nh || (nw === w && nh === h)) return;
      w = nw; h = nh;
      view.width = light.width = w; view.height = light.height = h;
      pupil = big ? Math.min(h * 0.38, Math.max(w * 0.3, 218 * dpr)) : Math.min(w, h) * 0.215;
      radius = big ? pupil * 2.45 : Math.min(w, h) / 2;
      lines = paint("lines", radius, pupil, look ? look.split(",") : null);
      text = paint("text", radius, pupil);
      if (calm) draw(0);
    }

    function draw(t) {
      const cx = w / 2, cy = h / 2;
      const goal = live.current.covered ? 2.8 : 1 + (calm ? 0 : Math.sin(t / 1700) * 0.012);
      open = calm ? goal : open + (goal - open) * 0.07;
      live.current.open = open;
      // The light follows the mouse. Without a mouse (phone) it moves around by itself.
      const auto = calm ? -0.7 : t / 3800;
      const to = mouse ?? { x: cx + Math.cos(auto) * pupil * 1.55, y: cy + Math.sin(auto) * pupil * 1.55 };
      lamp = lamp && !calm ? { x: lamp.x + (to.x - lamp.x) * 0.1, y: lamp.y + (to.y - lamp.y) * 0.1 } : to;
      const turn = calm ? 0 : Math.sin(t / 9000) * 0.05;

      const spin = (ctx, layer, angle) => { ctx.save(); ctx.translate(cx, cy); ctx.rotate(angle); ctx.drawImage(layer, -radius, -radius); ctx.restore(); };
      g.globalCompositeOperation = "source-over";
      g.clearRect(0, 0, w, h);
      g.globalAlpha = big ? 0.62 : 1; spin(g, lines, look ? 0 : turn); g.globalAlpha = 1;

      if (!look) {                                                // the hidden text, only inside the light
        const reach = pupil * 1.05;
        lg.globalCompositeOperation = "source-over"; lg.clearRect(0, 0, w, h);
        spin(lg, lines, turn); spin(lg, text, turn);
        const spot = lg.createRadialGradient(lamp.x, lamp.y, 0, lamp.x, lamp.y, reach);
        spot.addColorStop(0, "#000"); spot.addColorStop(0.45, "rgba(0,0,0,.65)"); spot.addColorStop(1, "transparent");
        lg.globalCompositeOperation = "destination-in"; lg.fillStyle = spot; lg.fillRect(0, 0, w, h);
        g.globalCompositeOperation = "lighter"; g.drawImage(light, 0, 0);
      }
      const p = pupil * open;                                     // the pupil: a dark circle with a soft edge
      const dark = g.createRadialGradient(cx, cy, 0, cx, cy, p * 1.08);
      dark.addColorStop(0, "#09080f"); dark.addColorStop(0.88, "#09080f"); dark.addColorStop(1, "rgba(9,8,15,0)");
      g.globalCompositeOperation = "source-over"; g.fillStyle = dark; g.fillRect(0, 0, w, h);
    }

    const loop = (t) => { draw(t); raf = seen ? requestAnimationFrame(loop) : 0; };
    const move = (e) => {
      if (e.pointerType === "touch") return;
      const r = el.getBoundingClientRect();
      mouse = { x: ((e.clientX - r.left) * w) / r.width, y: ((e.clientY - r.top) * h) / r.height };
      if (calm) draw(0);
    };
    resize();
    const size = new ResizeObserver(resize); size.observe(el);
    const onScreen = new IntersectionObserver(([e]) => {          // do not draw when nobody can see it
      seen = e.isIntersecting;
      if (seen && !raf && !calm) raf = requestAnimationFrame(loop);
    });
    onScreen.observe(el);
    if (big) window.addEventListener("pointermove", move);
    return () => { cancelAnimationFrame(raf); raf = 0; seen = false; size.disconnect(); onScreen.disconnect(); window.removeEventListener("pointermove", move); };
  }, [look, big]);

  return (
    <div className={`eye ${big ? "big" : ""} ${className}`} ref={box}>
      <canvas ref={canvas} role="img" aria-label={label || "The UNSEEN eye"} />
      <div className="pupil">{children}</div>
    </div>
  );
}

// The eye with a name next to every slice. slices = [{ id, name, text, color }]
export function LabelledEye({ slices, onPick, children, label }) {
  return (
    <div className="labelled">
      <Eye slices={slices.map((s) => s.color)} label={label}>{children}</Eye>
      {slices.map((s, i) => {
        const angle = (i / slices.length) * TURN - TURN / 4, x = Math.cos(angle), y = Math.sin(angle);
        const side = Math.abs(x) < 0.2 ? "mid" : x > 0 ? "right" : "left";
        return (
          <button key={s.id} className={`tag ${side} ${y < 0 ? "up" : "down"}`} style={{ left: `${50 + x * 51}%`, top: `${50 + y * 51}%` }} onClick={() => onPick?.(s.id)} disabled={!onPick}>
            <b>{s.name}</b><span style={{ color: s.dim ? "var(--t2)" : s.color }}>{s.text}</span>
          </button>);
      })}
    </div>
  );
}
